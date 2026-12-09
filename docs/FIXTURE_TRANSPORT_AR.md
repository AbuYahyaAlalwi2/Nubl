# واجهة `fixture_transport.py`

واجهة اختبار صغيرة لجلب HTTP من **fixtures مملوكة للاختبارات** على `127.0.0.1` فقط. ليست محول أهداف عامة، ولا تصل إلى أهداف حيّة أو sandbox. المنفذ المحلي غير معزول عن عمليات محلية أخرى.

## الاستيراد

```python
from nubl.core.fixture_transport import (
    FixtureRegistry,
    FixtureTransport,
    FixtureResponse,
    FixtureTransportError,
    InvalidFixture,
    FixtureNotFound,
    FixtureCancelled,
    FixtureTimeout,
    FixtureSizeLimit,
)
from nubl.core.authorization import AuthorizationService
from nubl.core.request_limiter import RequestLimiter
```

## التسجيل

```python
registry = FixtureRegistry()
registry.register("local-fixture", server)
registry.unregister("local-fixture")
```

- `server` يجب أن يعرّف `server_address` بالشكل `(host, port)`.
- لا يُقبل إلا `host == "127.0.0.1"` ومنفذ صحيح بين 1 و65535.
- `fixture_id` يطابق `[A-Za-z0-9][A-Za-z0-9._-]{0,63}`، ولا يجوز تكراره.
- السجل داخل العملية ومملوك للاختبارات؛ العامل لا يزوّده بعنوان أو URL.
- `unregister` لا يرمي خطأ إذا لم يكن المعرّف مسجلاً.

## إنشاء الناقل

```python
transport = FixtureTransport(
    registry,
    AuthorizationService(database),
    RequestLimiter(rps=100.0, max_concurrent=1),
    max_bytes=1_048_576,
    timeout=5.0,
)
```

التوقيع:

```python
FixtureTransport(
    registry: FixtureRegistry,
    authorization: AuthorizationService,
    limiter: RequestLimiter,
    *,
    max_bytes: int = 1_048_576,
    timeout: float = 5.0,
)
```

`max_bytes` عدد صحيح غير سالب، و`timeout` رقم موجب محدود (finite). الأنواع الثلاثة الأولى يجب أن تكون من الأنواع المحددة. إعدادات `RequestLimiter` ثابتة بعد إنشائه؛ والـ limiter **لكل instance من `RequestLimiter` فقط**، وليس ضماناً عالمياً بين instances أو عمليات.

## الطلب

```python
response = transport.get(
    "local-fixture",
    "/health?case=ok",
    capability_id="fixture-capability",
    timeout=1.0,
    max_bytes=4096,
    cancel_event=cancel_event,
)
```

التوقيع:

```python
get(
    fixture_id: str,
    path: str,
    *,
    capability_id: str,
    cancel_event: threading.Event | None = None,
    timeout: float | None = None,
    max_bytes: int | None = None,
) -> FixtureResponse
```

`path` مسار نسبي غير فارغ، بطول أقصى 4096، بلا backslash أو محارف تحكم أو `.`/`..` أو fragment أو authority أو URL. إذا لم يبدأ بـ`/` تُضاف له `/`. الطلب GET فقط، بلا redirects، وبلا DNS: الاتصال يفتح مباشرة إلى العنوان المسجل `127.0.0.1` والمنفذ المسجل. قيمة التفويض الداخلية هي `fixture.localhost` مع العملية `http_get` والفئة `active-safe`؛ لا يختار العامل المضيف.

شكل النتيجة:

```python
@dataclass(frozen=True)
class FixtureResponse:
    status: int
    reason: str
    headers: Mapping[str, str]
    body: bytes
```

الاستجابة تقبل HTTP/1.0 أو HTTP/1.1 والحالات 200–599، عدا 204 و304. لا يدعم النقل `Transfer-Encoding`؛ و`Content-Length` يجب أن يكون عشرياً غير سالب وألا يتجاوز الحد. الحد يطبق على الجسم المعلن أو المقروء، والعناوين محدودة بـ64 KiB.

## التسلسل والزمن والإلغاء

1. يفحص الناقل الإلغاء ويسجل المسار والخيارات.
2. يجري **قرار تفويض نقطي أول**.
3. عند السماح يبدأ `timeout`؛ وهو يحد انتظار الـ limiter وعمليات الشبكة، ولا يضمن مهلة قسرية للتنظيف أو لقرار التفويض المتزامن.
4. ينتظر حجز الـ limiter مع الإلغاء التعاوني.
5. يجري **قرار تفويض نقطي ثانٍ** بعد الحجز مباشرة.
6. يفحص الإلغاء والمهلة المتبقية، ثم يفتح socket غير متزامن ويقرأ الاستجابة.

`AuthorizationService.decide` متزامن وغير قابل للقطع قسراً؛ لذلك قد يتجاوز قرار التفويض نفسه المهلة، ولا يبدأ timeout إلا بعد القرار الأول. القراران ليسا إلغاءً فورياً ولا ضماناً لإبطال التنفيذ الجاري؛ القرار الثاني يضيّق سباق الإلغاء فقط. بعد القرار الثاني يُفحص الوقت قبل فتح socket.

الـ limiter يغطي الحجز والاتصال والطلب وقراءة العناوين والجسم وجميع مسارات التنظيف، ويُحرر دائماً عند النجاح أو الخطأ. انتظار الشبكة مقسم إلى فواصل قصيرة لمراقبة المهلة والإلغاء تعاونياً. لا يمكن قطع `decide` المتزامن قسراً.

## الاستثناءات

- `InvalidFixture`: مدخل أو إعداد fixture غير صالح.
- `FixtureNotFound`: المعرّف غير مسجل.
- `ScopeDenied`: رفض قرار التفويض.
- `FixtureCancelled`: إلغاء تعاوني عبر `cancel_event`.
- `FixtureTimeout`: انتهاء مهلة الحجز أو الشبكة أو المهلة قبل الاتصال.
- `FixtureSizeLimit`: تجاوز `max_bytes` أو `Content-Length` غير صالح.
- `FixtureTransportError`: فشل socket أو HTTP أو صيغة استجابة غير مدعومة.

```python
try:
    result = transport.get("local-fixture", "/health", capability_id="fixture-capability")
except (FixtureCancelled, FixtureTimeout, FixtureTransportError) as exc:
    # معالجة فشل اختبار محلي دون إعادة توجيه أو تبديل هدف
    raise
```

## حدود الدعم

هذه واجهة fixtures محلية لا عميلاً عاماً ولا sandbox ولا مساراً لأهداف حيّة. لا يُستنتج منها عزل المنفذ أو إلغاء فوري أو DNS أو redirects أو limiter مشتركاً بين instances. لا تُعلن دعماً لـWindows قبل إثباته في CI.
