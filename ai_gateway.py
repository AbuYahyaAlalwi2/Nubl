import json
import urllib.error
import urllib.request
from urllib.parse import quote, urlsplit
from dataclasses import dataclass, field

from core.cost_guard import normalize_usage


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, request, response, code, message, headers, new_url):
        return None


@dataclass
class GatewayResponse:
    text: str
    tool_calls: list
    raw: dict
    usage: dict = field(default_factory=dict)


class AIGateway:
    MAX_RESPONSE_BYTES = 4 * 1024 * 1024
    MAX_MESSAGES = 40

    def __init__(self, provider, model, api_key="", timeout=30):
        provider_names = {"Claude", "DeepSeek", "Gemini", "OpenAI", "OpenRouter", "Ollama"}
        if provider not in provider_names:
            raise ValueError("مزود AI غير مدعوم.")
        if not model:
            raise ValueError("النموذج مطلوب.")
        if provider != "Ollama" and not api_key:
            raise ValueError("مفتاح المزود مطلوب.")
        self.provider = provider
        self.model = model
        self.api_key = api_key
        self.timeout = timeout

    def _post(self, url, headers, payload):
        parsed = urlsplit(url)
        expected_hosts = {
            "Claude": {"api.anthropic.com"},
            "DeepSeek": {"api.deepseek.com"},
            "OpenAI": {"api.openai.com"},
            "OpenRouter": {"openrouter.ai"},
            "Gemini": {"generativelanguage.googleapis.com"},
            "Ollama": {"127.0.0.1"},
        }
        expected_scheme = "http" if self.provider == "Ollama" else "https"
        if (
            parsed.scheme != expected_scheme
            or parsed.hostname not in expected_hosts[self.provider]
            or parsed.username
            or parsed.password
            or parsed.port not in {None, 443 if expected_scheme == "https" else 11434}
        ):
            raise ValueError("نقطة نهاية AI غير مسموحة.")
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        if len(body) > self.MAX_RESPONSE_BYTES:
            raise ValueError("طلب النموذج يتجاوز الحد الأقصى.")
        request = urllib.request.Request(
            url,
            data=body,
            headers=headers,
            method="POST",
        )
        opener = (
            urllib.request.build_opener(
                urllib.request.ProxyHandler({}),
                _NoRedirectHandler,
            )
            if self.provider == "Ollama"
            else urllib.request.build_opener(_NoRedirectHandler)
        )
        try:
            with opener.open(request, timeout=self.timeout) as response:
                if response.status < 200 or response.status >= 300:
                    raise RuntimeError("استجاب المزود برمز HTTP {}.".format(response.status))
                result = response.read(self.MAX_RESPONSE_BYTES + 1)
                if len(result) > self.MAX_RESPONSE_BYTES:
                    raise RuntimeError("استجابة مزود AI تجاوزت الحد الأقصى.")
        except urllib.error.HTTPError as error:
            raise RuntimeError("رفض المزود الطلب (HTTP {}).".format(error.code)) from error
        except urllib.error.URLError as error:
            raise RuntimeError("تعذر الاتصال بالمزود: {}".format(error.reason)) from error
        try:
            decoded = json.loads(result.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as error:
            raise RuntimeError("أعاد المزود استجابة غير صالحة.") from error
        if not isinstance(decoded, dict):
            raise RuntimeError("أعاد المزود استجابة JSON غير متوقعة.")
        return decoded

    def chat(self, messages, tools=None):
        if not isinstance(messages, list) or not messages:
            raise ValueError("قائمة الرسائل مطلوبة.")
        if len(messages) > self.MAX_MESSAGES:
            raise ValueError("تجاوزت المحادثة حد الرسائل.")
        tools = tools or []
        if self.provider == "Claude":
            return self._claude(messages, tools)
        if self.provider == "Gemini":
            return self._gemini(messages, tools)
        if self.provider == "Ollama":
            return self._ollama(messages, tools)
        return self._openai_compatible(messages, tools)

    def _openai_compatible(self, messages, tools):
        if self.provider == "DeepSeek":
            url = "https://api.deepseek.com/chat/completions"
        elif self.provider == "OpenRouter":
            url = "https://openrouter.ai/api/v1/chat/completions"
        else:
            url = "https://api.openai.com/v1/chat/completions"
        payload = {
            "model": self.model,
            "messages": messages[-self.MAX_MESSAGES:],
            "temperature": 0,
            "max_tokens": 2000,
        }
        if tools:
            payload["tools"] = [
                {
                    "type": "function",
                    "function": {
                        "name": tool.name,
                        "description": tool.description,
                        "parameters": tool.input_schema,
                    },
                }
                for tool in tools
            ]
            payload["tool_choice"] = "auto"
        response = self._post(
            url,
            {
                "Accept": "application/json",
                "Content-Type": "application/json",
                "Authorization": "Bearer " + self.api_key,
            },
            payload,
        )
        choice = (response.get("choices") or [{}])[0]
        message = choice.get("message") or {}
        tool_calls = []
        for call in message.get("tool_calls") or []:
            function = call.get("function") or {}
            try:
                arguments = json.loads(function.get("arguments") or "{}")
            except json.JSONDecodeError:
                continue
            tool_calls.append(
                {
                    "id": call.get("id") or "",
                    "name": function.get("name") or "",
                    "arguments": arguments,
                }
            )
        return GatewayResponse(
            text=message.get("content") or "",
            tool_calls=tool_calls,
            raw=response,
            usage=normalize_usage(self.provider, response.get("usage")),
        )

    def _claude(self, messages, tools):
        system_parts = [
            item["content"] for item in messages
            if item.get("role") == "system"
        ]
        chat_messages = [
            {"role": item["role"], "content": item["content"]}
            for item in messages[-self.MAX_MESSAGES:]
            if item.get("role") in {"user", "assistant"}
        ]
        payload = {
            "model": self.model,
            "max_tokens": 2000,
            "messages": chat_messages,
            "temperature": 0,
        }
        if system_parts:
            payload["system"] = "\n".join(system_parts)
        if tools:
            payload["tools"] = [
                {
                    "name": tool.name,
                    "description": tool.description,
                    "input_schema": tool.input_schema,
                }
                for tool in tools
            ]
        response = self._post(
            "https://api.anthropic.com/v1/messages",
            {
                "Accept": "application/json",
                "Content-Type": "application/json",
                "x-api-key": self.api_key,
                "anthropic-version": "2023-06-01",
            },
            payload,
        )
        text_parts = []
        tool_calls = []
        for block in response.get("content") or []:
            if block.get("type") == "text":
                text_parts.append(block.get("text") or "")
            elif block.get("type") == "tool_use":
                tool_calls.append(
                    {
                        "id": block.get("id") or "",
                        "name": block.get("name") or "",
                        "arguments": block.get("input") or {},
                    }
                )
        return GatewayResponse(
            text="\n".join(text_parts),
            tool_calls=tool_calls,
            raw=response,
            usage=normalize_usage("Claude", response.get("usage")),
        )

    def _gemini(self, messages, tools):
        system_instruction = "\n".join(
            item["content"] for item in messages if item.get("role") == "system"
        )
        contents = []
        for item in messages[-self.MAX_MESSAGES:]:
            if item.get("role") not in {"user", "assistant"}:
                continue
            role = "model" if item["role"] == "assistant" else "user"
            contents.append(
                {"role": role, "parts": [{"text": item["content"]}]}
            )
        payload = {"contents": contents}
        if system_instruction:
            payload["systemInstruction"] = {
                "parts": [{"text": system_instruction}]
            }
        if tools:
            payload["tools"] = [
                {
                    "functionDeclarations": [
                        {
                            "name": tool.name,
                            "description": tool.description,
                            "parameters": tool.input_schema,
                        }
                        for tool in tools
                    ]
                }
            ]
        url = (
            "https://generativelanguage.googleapis.com/v1beta/models/"
            + quote(self.model, safe="")
            + ":generateContent"
        )
        response = self._post(
            url,
            {
                "Accept": "application/json",
                "Content-Type": "application/json",
                "x-goog-api-key": self.api_key,
            },
            payload,
        )
        text_parts = []
        tool_calls = []
        for candidate in response.get("candidates") or []:
            for part in ((candidate.get("content") or {}).get("parts") or []):
                if "text" in part:
                    text_parts.append(part["text"])
                function_call = part.get("functionCall")
                if function_call:
                    tool_calls.append(
                        {
                            "id": function_call.get("name") or "",
                            "name": function_call.get("name") or "",
                            "arguments": function_call.get("args") or {},
                        }
                    )
        return GatewayResponse(
            text="\n".join(text_parts),
            tool_calls=tool_calls,
            raw=response,
            usage=normalize_usage("Gemini", response.get("usageMetadata")),
        )

    def _ollama(self, messages, tools):
        payload = {
            "model": self.model,
            "messages": messages[-self.MAX_MESSAGES:],
            "stream": False,
            "options": {"temperature": 0},
        }
        if tools:
            payload["tools"] = [
                {
                    "type": "function",
                    "function": {
                        "name": tool.name,
                        "description": tool.description,
                        "parameters": tool.input_schema,
                    },
                }
                for tool in tools
            ]
        response = self._post(
            "http://127.0.0.1:11434/api/chat",
            {"Accept": "application/json", "Content-Type": "application/json"},
            payload,
        )
        message = response.get("message") or {}
        tool_calls = []
        for call in message.get("tool_calls") or []:
            function = call.get("function") or {}
            tool_calls.append(
                {
                    "id": function.get("name") or "",
                    "name": function.get("name") or "",
                    "arguments": function.get("arguments") or {},
                }
            )
        return GatewayResponse(
            text=message.get("content") or "",
            tool_calls=tool_calls,
            raw=response,
            usage=normalize_usage("Ollama", response),
        )
