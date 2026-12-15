"""تقدير تكلفة نماذج AI المحلية والسحابية وفرض سقف التكلفة اليومي.

لا يُرسل هذا الملف أي طلبات شبكة؛ يعمل فقط على أرقام الاستخدام التي يعيدها
المزود بعد استدعاء ناجح، وعلى عدّاد التكلفة المخزّن محلياً في SQLite.
"""

from datetime import datetime, timezone

# السعر بالدولار لكل مليون رمز: (المدخلات، المخرجات). قيم تقديرية متحفظة.
PROVIDER_PRICING = {
    "Claude": (3.0, 15.0),
    "OpenAI": (2.5, 10.0),
    "DeepSeek": (0.27, 1.10),
    "Gemini": (0.075, 0.30),
    "Ollama": (0.0, 0.0),
}
DEFAULT_PRICING = (3.0, 15.0)


class DailyCostLimitExceeded(RuntimeError):
    """يُرفع عند تجاوز سقف التكلفة اليومي المحدد للمزود."""


def normalize_usage(provider, raw):
    """يوحّد حقول الاستخدام عبر المزودات إلى قاموس بمفاتيح موحّدة."""
    raw = raw if isinstance(raw, dict) else {}
    if provider == "Claude":
        input_tokens = raw.get("input_tokens")
        output_tokens = raw.get("output_tokens")
    elif provider == "Gemini":
        input_tokens = raw.get("promptTokenCount")
        output_tokens = raw.get("candidatesTokenCount")
    elif provider == "Ollama":
        input_tokens = raw.get("prompt_eval_count")
        output_tokens = raw.get("eval_count")
    else:
        input_tokens = raw.get("prompt_tokens")
        output_tokens = raw.get("completion_tokens")
    return {
        "input_tokens": _as_count(input_tokens),
        "output_tokens": _as_count(output_tokens),
    }


def estimate_cost(provider, usage):
    """يقدّر التكلفة بالدولار من عدد رموز الإدخال والإخراج."""
    if not isinstance(usage, dict):
        return 0.0
    input_price, output_price = PROVIDER_PRICING.get(provider, DEFAULT_PRICING)
    input_tokens = _as_count(usage.get("input_tokens"))
    output_tokens = _as_count(usage.get("output_tokens"))
    cost = (input_tokens * input_price + output_tokens * output_price) / 1_000_000
    return round(cost, 6)


def enforce_daily_limit(db, provider, daily_limit, today=None):
    """يرفع استثناءً إذا بلغ مجموع تكلفة اليوم السقف المسموح للمزود.

    السقف بقيمة صفر أو أقل يعني "بلا حد" ولا يُفرض أي منع.
    """
    if (
        isinstance(daily_limit, bool)
        or not isinstance(daily_limit, (int, float))
        or daily_limit <= 0
    ):
        return 0.0
    if today is None:
        today = datetime.now(timezone.utc).date().isoformat()
    spent = db.daily_model_cost(day=today, provider=provider)
    if spent >= daily_limit:
        raise DailyCostLimitExceeded(
            "تم بلوغ سقف التكلفة اليومي لمزود {} ({} من {} دولار)؛ "
            "ارفع السقف من إعدادات AI Providers أو انتظر اليوم التالي.".format(
                provider,
                round(spent, 4),
                daily_limit,
            )
        )
    return spent


def _as_count(value):
    if isinstance(value, bool) or not isinstance(value, (int, float)) or value < 0:
        return 0
    return int(value)
