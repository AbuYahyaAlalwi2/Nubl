from dataclasses import dataclass

from recon_adapters import PolicyRangeAdapter


@dataclass(frozen=True)
class PolicyReviewPlan:
    program_id: int
    policy_id: int
    source_url: str
    steps: tuple
    candidates: dict
    requires_human_review: bool = True
    active_testing_enabled: bool = False


class PolicyPlanner:
    def __init__(self, db, range_adapter=None):
        self.db = db
        self.range_adapter = range_adapter or PolicyRangeAdapter()

    def create_review_plan(self, program_id):
        policies = self.db.policies(program_id)
        if not policies:
            raise ValueError("لا توجد سياسة محفوظة للبرنامج.")
        policy = policies[0]
        candidates = self.range_adapter.extract(policy["content"])
        return PolicyReviewPlan(
            program_id=program_id,
            policy_id=policy["id"],
            source_url=policy["source_url"],
            steps=(
                "قراءة نسخة السياسة المحفوظة فقط",
                "استخراج نطاق واستثناءات مرشحة",
                "عرض المرشحات للمراجعة البشرية",
                "عدم إرسال طلبات إلى الأصول المستخرجة",
            ),
            candidates=candidates,
        )

    def select_program_for_command(self, command):
        programs = self.db.programs()
        policies = self.db.policies()
        program_ids = {policy["program_id"] for policy in policies}
        matches = [
            program["id"]
            for program in programs
            if program["id"] in program_ids
            and program["name"].casefold() in command.casefold()
        ]
        if len(matches) == 1:
            return matches[0]
        if len(program_ids) == 1:
            return next(iter(program_ids))
        if not program_ids:
            raise ValueError("لا توجد سياسات محفوظة لتحليلها.")
        raise ValueError("اذكر اسم البرنامج المحفوظ لتحديد السياسة المقصودة.")

    @staticmethod
    def format_plan(plan):
        rows = [
            "خطة مراجعة سياسة — قراءة محلية فقط",
            "المصدر: {}".format(plan.source_url or "غير محدد"),
            "",
        ]
        rows.extend("- {}".format(step) for step in plan.steps)
        rows.extend(
            [
                "",
                "نطاقات مرشحة تحتاج مراجعة: {}".format(
                    ", ".join(plan.candidates["domains"]) or "لم يُعثر على أسماء نطاقات"
                ),
                "روابط مرشحة: {}".format(
                    ", ".join(plan.candidates["urls"]) or "لا توجد"
                ),
                "استثناءات مرشحة: {}".format(
                    ", ".join(plan.candidates["excluded"]) or "لا توجد"
                ),
                "",
                "هذه المرشحات لا تثبت التفويض ولا تُشغّل فحصاً.",
            ]
        )
        return "\n".join(rows)
