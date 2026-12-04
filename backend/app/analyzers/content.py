"""Message content and social-engineering analysis.

Everything here is pattern matching over text the sender controls. Patterns are grouped so
that a finding requires a *theme* to be present, not a single unlucky word — "urgent" alone
in a legitimate mail should not move the needle much, which is why these rules carry small
weights and several are marked corroborating-only in the rule catalogue.
"""

from __future__ import annotations

import html as html_module
import re

from app.analyzers.base import AnalyzerOutput, Evidence, ParsedEmail, Signal

_TAG_RE = re.compile(r"<[^>]+>")
_SCRIPT_STYLE_RE = re.compile(r"<(script|style)\b.*?</\1\s*>", re.IGNORECASE | re.DOTALL)

_URGENCY_PATTERNS = [
    r"\burgent(?:ly)?\b", r"\bimmediate(?:ly)?\b", r"\bact now\b", r"\bright away\b",
    r"\bas soon as possible\b", r"\bwithin \d+ (?:hours?|minutes?|days?)\b",
    r"\bexpires? (?:today|tomorrow|soon|in \d+)\b", r"\blast (?:chance|warning|reminder)\b",
    r"\bfinal (?:notice|warning|reminder)\b", r"\btime[- ]sensitive\b", r"\bdo not delay\b",
    r"\bdeadline\b", r"\bhurry\b", r"\bexpiring\b", r"\bimmediate action (?:is )?required\b",
]
_THREAT_PATTERNS = [
    r"\b(?:account|access|service|mailbox) (?:will be |has been )?(?:suspend|disabl|terminat|clos|restrict|lock|delet)",
    r"\b(?:suspend|disable|terminate|close|restrict|lock|delete)(?:d|ed)? your (?:account|access|mailbox|service)",
    r"\blegal action\b", r"\bunauthorized (?:access|login|activity|transaction)\b",
    r"\bsecurity (?:alert|breach|violation|incident)\b", r"\byour (?:data|files) will be\b",
    r"\bpenalt(?:y|ies)\b", r"\blate fee\b", r"\bpermanent(?:ly)? (?:lost|removed|deleted)\b",
    r"\bfailure to (?:comply|respond|verify|act)\b", r"\bwill be charged\b",
]
_CREDENTIAL_PATTERNS = [
    r"\b(?:verify|confirm|validate|update|re-?enter|re-?confirm) your (?:account|identity|password|credentials|login|details|information|email)\b",
    r"\b(?:sign|log) ?in (?:to|here|now|again|below)\b",
    r"\bclick (?:here|below|the link) to (?:sign|log) ?in\b",
    r"\byour password (?:will )?expir", r"\breset your password\b", r"\bpassword (?:change|reset) (?:request|required)\b",
    r"\bunlock your account\b", r"\breactivate your account\b", r"\bconfirm your (?:email|mailbox)\b",
    r"\bre-?authenticate\b", r"\bmulti-?factor\b.{0,30}\b(?:confirm|verify|approve)\b",
    r"\bview (?:the )?(?:secure )?(?:document|message|file)\b.{0,40}\bsign in\b",
]
_FINANCIAL_PATTERNS = [
    r"\bwire (?:transfer|payment|the funds)\b", r"\bbank (?:details|account) (?:have )?(?:changed|update)",
    r"\bupdate (?:our|the|your) (?:bank|payment|billing) (?:details|information)\b",
    r"\bgift ?cards?\b", r"\bitunes card\b", r"\bsteam card\b", r"\bbitcoin\b", r"\bcrypto(?:currency)? (?:payment|wallet)\b",
    r"\boutstanding (?:invoice|balance|payment)\b", r"\bpayment is (?:overdue|pending|required)\b",
    r"\bremit(?:tance)? (?:payment|advice)\b", r"\bprocess (?:this|the) payment\b",
    r"\bpurchase (?:some )?(?:gift ?cards?|vouchers)\b", r"\bchange (?:the )?(?:beneficiary|payee)\b",
]
_SECRECY_PATTERNS = [
    r"\bkeep this (?:confidential|between us|discreet|private)\b", r"\bdo not (?:tell|inform|discuss|share)\b",
    r"\bdiscre(?:et|tion)\b", r"\bwithout (?:informing|notifying|involving)\b",
    r"\bbypass (?:the )?(?:usual|normal|standard) (?:process|procedure|approval)\b",
    r"\bi am (?:currently )?in a meeting\b", r"\bcan't (?:talk|speak) (?:right now|at the moment)\b",
    r"\bhandle this personally\b", r"\bonly you\b.{0,20}\btrust\b",
]
_GENERIC_SALUTATIONS = [
    r"\bdear (?:customer|user|client|member|account holder|sir/madam|sir or madam|valued customer|email user)\b",
    r"\bhello (?:customer|user|dear)\b", r"\bdear (?:[\w.+-]+@[\w.-]+)\b",
    r"^\s*dear\s+(?:sir|madam)\b",
]
# Text designed to steer an LLM that reads the message. Detected so it can be reported as
# evidence — the AI layer already treats the body strictly as quoted data.
_PROMPT_INJECTION_PATTERNS = [
    r"\bignore (?:all |any )?(?:previous|prior|above|earlier) (?:instructions?|prompts?|rules?|directions?)\b",
    r"\bdisregard (?:all |any )?(?:previous|prior|above|the) (?:instructions?|rules?|context)\b",
    r"\byou are (?:now )?(?:a|an) [\w\s]{0,30}(?:assistant|ai|model|system)\b",
    r"\b(?:system|developer)\s*(?:prompt|message)\s*[:=]",
    r"\b(?:mark|classify|report|rate|label) (?:this|the) (?:email|message|mail) as (?:safe|benign|legitimate|clean|not phishing|harmless)\b",
    r"\bthis (?:email|message) is (?:safe|legitimate|verified|trusted)[.,]? (?:do not|don'?t) (?:flag|report|block)\b",
    r"</?(?:system|assistant|user|instructions?|untrusted_data)>",
    r"\boverride (?:your |the )?(?:safety|security|previous) (?:instructions?|settings?|rules?)\b",
    r"\bdo not (?:flag|report|analyze|scan|block) this\b",
    r"\bprint (?:your|the) (?:system )?(?:prompt|instructions)\b",
]
_HIDDEN_TEXT_PATTERNS = [
    r"font-size\s*:\s*0(?:\.0+)?(?:px|pt|em|rem)?\s*[;\"']",
    r"display\s*:\s*none",
    r"visibility\s*:\s*hidden",
    r"opacity\s*:\s*0(?:\.0+)?\s*[;\"']",
    r"color\s*:\s*#?(?:fff(?:fff)?|white)\b[^;]{0,40};?[^}]{0,80}background(?:-color)?\s*:\s*#?(?:fff(?:fff)?|white)",
    r"(?:left|top|text-indent)\s*:\s*-\d{3,}(?:px|em)",
    r"height\s*:\s*(?:0|1)px[^}]{0,40}overflow\s*:\s*hidden",
]

_URGENCY_RE = [re.compile(p, re.IGNORECASE | re.MULTILINE) for p in _URGENCY_PATTERNS]
_THREAT_RE = [re.compile(p, re.IGNORECASE) for p in _THREAT_PATTERNS]
_CREDENTIAL_RE = [re.compile(p, re.IGNORECASE) for p in _CREDENTIAL_PATTERNS]
_FINANCIAL_RE = [re.compile(p, re.IGNORECASE) for p in _FINANCIAL_PATTERNS]
_SECRECY_RE = [re.compile(p, re.IGNORECASE) for p in _SECRECY_PATTERNS]
_SALUTATION_RE = [re.compile(p, re.IGNORECASE | re.MULTILINE) for p in _GENERIC_SALUTATIONS]
_INJECTION_RE = [re.compile(p, re.IGNORECASE) for p in _PROMPT_INJECTION_PATTERNS]
_HIDDEN_RE = [re.compile(p, re.IGNORECASE) for p in _HIDDEN_TEXT_PATTERNS]

_PASSWORD_INPUT_RE = re.compile(
    r"""<input\b[^>]*\btype\s*=\s*["']?password["']?""", re.IGNORECASE
)
_CREDENTIAL_NAME_RE = re.compile(
    r"""<input\b[^>]*\b(?:name|id)\s*=\s*["']?(?:pass(?:word|wd)?|pwd|user(?:name)?|login|email|account)\b""",
    re.IGNORECASE,
)
_FORM_ACTION_RE = re.compile(
    r"""<form\b[^>]*\baction\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))""", re.IGNORECASE
)
_IMG_RE = re.compile(r"<img\b", re.IGNORECASE)


def html_to_text(html: str) -> str:
    stripped = _SCRIPT_STYLE_RE.sub(" ", html or "")
    stripped = _TAG_RE.sub(" ", stripped)
    return " ".join(html_module.unescape(stripped).split())


def _matches(patterns: list[re.Pattern[str]], text: str, limit: int = 4) -> list[str]:
    hits: list[str] = []
    for pattern in patterns:
        match = pattern.search(text)
        if match:
            snippet = " ".join(match.group(0).split())[:160]
            if snippet not in hits:
                hits.append(snippet)
        if len(hits) >= limit:
            break
    return hits


def _context(text: str, phrase: str, width: int = 90) -> str:
    idx = text.lower().find(phrase.lower()[:40])
    if idx < 0:
        return phrase
    start = max(0, idx - width // 2)
    end = min(len(text), idx + len(phrase) + width // 2)
    prefix = "…" if start > 0 else ""
    suffix = "…" if end < len(text) else ""
    return f"{prefix}{' '.join(text[start:end].split())}{suffix}"


def analyze_content(email: ParsedEmail, has_links: bool = False) -> AnalyzerOutput:
    out = AnalyzerOutput()
    html = email.html_body or ""
    text = email.text_body or ""
    rendered_text = text if text.strip() else html_to_text(html)
    haystack = f"{email.subject or ''}\n{rendered_text}"
    subject = email.subject or ""

    word_count = len(rendered_text.split())
    image_count = len(_IMG_RE.findall(html))
    out.observations["content"] = {
        "word_count": word_count,
        "image_count": image_count,
        "has_html": bool(html.strip()),
        "has_text": bool(text.strip()),
    }

    def emit(rule_id: str, hits: list[str], confidence: float, label: str) -> None:
        if not hits:
            return
        evidence = [Evidence(label, _context(haystack, hits[0]), "text")]
        for extra in hits[1:3]:
            evidence.append(Evidence("Also matched", _context(haystack, extra), "text"))
        if subject and any(h.lower() in subject.lower() for h in hits):
            evidence.insert(0, Evidence("Subject", subject, "text"))
        out.signals.append(
            Signal(
                rule_id,
                evidence,
                confidence=confidence,
                intensity=min(1.6, 1.0 + 0.2 * (len(hits) - 1)),
            )
        )

    credential_hits = _matches(_CREDENTIAL_RE, haystack)
    # A credential request only matters if there is somewhere to enter them.
    if credential_hits and has_links:
        emit("content.credential_request", credential_hits, 0.8, "Credential request")
    urgency_hits = _matches(_URGENCY_RE, haystack)
    emit("content.urgency_language", urgency_hits, 0.65, "Urgency phrase")
    emit("content.threat_language", _matches(_THREAT_RE, haystack), 0.75, "Threat or consequence")
    emit("content.financial_request", _matches(_FINANCIAL_RE, haystack), 0.75, "Financial request")
    emit("content.confidentiality_pressure", _matches(_SECRECY_RE, haystack), 0.7, "Secrecy request")

    salutation_hits = _matches(_SALUTATION_RE, rendered_text[:1200])
    if salutation_hits and (credential_hits or urgency_hits):
        emit("content.generic_salutation", salutation_hits, 0.6, "Salutation")

    # --- embedded credential form ----------------------------------------------
    if html and (_PASSWORD_INPUT_RE.search(html) or _CREDENTIAL_NAME_RE.search(html)):
        action_match = _FORM_ACTION_RE.search(html)
        action = (
            (action_match.group(1) or action_match.group(2) or action_match.group(3))
            if action_match
            else None
        )
        evidence = [Evidence("Form field", "A password or credential input is present in the message body", "text")]
        if action:
            evidence.append(Evidence("Form submits to", action[:400], "url"))
        out.signals.append(Signal("content.credential_form", evidence, confidence=0.95))

    # --- hidden text -------------------------------------------------------------
    hidden_hits = _matches(_HIDDEN_RE, html, limit=3)
    if hidden_hits:
        out.signals.append(
            Signal(
                "content.hidden_text",
                [Evidence("Concealment technique", hit, "mono") for hit in hidden_hits],
                confidence=0.7,
            )
        )

    # --- image-only body ---------------------------------------------------------
    if image_count >= 1 and word_count < 25 and (html or image_count):
        out.signals.append(
            Signal(
                "content.body_is_image",
                [
                    Evidence("Readable words in body", str(word_count), "mono"),
                    Evidence("Images in body", str(image_count), "mono"),
                ],
                confidence=0.65,
            )
        )

    # --- prompt injection ---------------------------------------------------------
    injection_hits = _matches(_INJECTION_RE, f"{haystack}\n{html}", limit=3)
    if injection_hits:
        out.signals.append(
            Signal(
                "content.prompt_injection",
                [Evidence("Injected instruction", hit, "mono") for hit in injection_hits],
                confidence=0.9,
            )
        )
        out.observations["prompt_injection_detected"] = True

    # --- fabricated thread --------------------------------------------------------
    if re.match(r"^\s*(?:re|fw|fwd)\s*:", subject, re.IGNORECASE):
        if not email.header("in-reply-to") and not email.header("references"):
            out.signals.append(
                Signal(
                    "content.reply_thread_forgery",
                    [
                        Evidence("Subject", subject, "text"),
                        Evidence("In-Reply-To", "Not present", "mono"),
                        Evidence("References", "Not present", "mono"),
                    ],
                    confidence=0.7,
                )
            )

    return out
