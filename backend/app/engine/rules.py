"""Detection rule catalogue.

A rule has two halves:

* **Definition** (here, in code) — identity, category, copy, default weight/severity and the
  provider it depends on. Analyzers reference rules by `id` when they emit a `Signal`.
* **Configuration** (`detection_rules` table) — the operator-tunable weight, severity and
  enabled flag, seeded from the definition and editable by administrators.

Adding a detection means adding a `RuleDefinition` here plus the analyzer code that emits
its signal. Nothing else in the codebase needs to change.
"""

from __future__ import annotations

from dataclasses import dataclass

from app.models.enums import FindingCategory as Cat
from app.models.enums import Severity as Sev


@dataclass(frozen=True, slots=True)
class RuleDefinition:
    id: str
    name: str
    category: Cat
    severity: Sev
    weight: int
    description: str
    recommendation: str
    rationale: str = ""
    # When set, the rule is only meaningful if that integration is configured.
    requires_provider: str | None = None
    # A rule that on its own is never sufficient to call something phishing.
    corroborating_only: bool = False


RULES: tuple[RuleDefinition, ...] = (
    # ---------------------------------------------------------------- authentication
    RuleDefinition(
        id="auth.spf_fail",
        name="SPF failure",
        category=Cat.AUTHENTICATION,
        severity=Sev.HIGH,
        weight=15,
        description=(
            "The sending server is not authorised to send mail for the sender's domain. "
            "SPF explicitly rejected the connecting IP."
        ),
        recommendation="Treat the sender address as unverified and confirm through a separate channel.",
        rationale="A hard SPF failure means the domain owner published a policy that excludes this sender.",
    ),
    RuleDefinition(
        id="auth.spf_softfail",
        name="SPF soft failure",
        category=Cat.AUTHENTICATION,
        severity=Sev.MEDIUM,
        weight=8,
        description="SPF marked the sending server as probably unauthorised (`~all` policy).",
        recommendation="Corroborate the sender identity before acting on the message.",
        corroborating_only=True,
    ),
    RuleDefinition(
        id="auth.spf_missing",
        name="No SPF result",
        category=Cat.AUTHENTICATION,
        severity=Sev.LOW,
        weight=4,
        description="No SPF evaluation is present, so the sending server could not be verified.",
        recommendation="Consider requiring authenticated mail from this correspondent's domain.",
        corroborating_only=True,
    ),
    RuleDefinition(
        id="auth.dkim_fail",
        name="DKIM failure",
        category=Cat.AUTHENTICATION,
        severity=Sev.HIGH,
        weight=15,
        description=(
            "The DKIM signature did not verify. The message content or headers were altered "
            "in transit, or the signature was forged."
        ),
        recommendation="Do not trust the message content; verify with the sender directly.",
    ),
    RuleDefinition(
        id="auth.dkim_missing",
        name="Message not DKIM signed",
        category=Cat.AUTHENTICATION,
        severity=Sev.LOW,
        weight=5,
        description="The message carries no DKIM signature, so its integrity cannot be verified.",
        recommendation="Weigh other indicators; many legitimate senders still do not sign.",
        corroborating_only=True,
    ),
    RuleDefinition(
        id="auth.dmarc_fail",
        name="DMARC failure",
        category=Cat.AUTHENTICATION,
        severity=Sev.HIGH,
        weight=20,
        description=(
            "DMARC failed: neither SPF nor DKIM produced a domain-aligned pass, so the visible "
            "From address is not backed by any authenticated identity."
        ),
        recommendation="Treat the From address as spoofed until proven otherwise. Report the message.",
        rationale="DMARC alignment is the strongest routine signal that a From address is genuine.",
    ),
    RuleDefinition(
        id="auth.dmarc_missing",
        name="No DMARC result",
        category=Cat.AUTHENTICATION,
        severity=Sev.LOW,
        weight=5,
        description="No DMARC evaluation is present for the sender domain.",
        recommendation="Verify whether the sending domain publishes a DMARC policy.",
        corroborating_only=True,
    ),
    RuleDefinition(
        id="auth.alignment_fail",
        name="Authentication domain misalignment",
        category=Cat.AUTHENTICATION,
        severity=Sev.MEDIUM,
        weight=10,
        description=(
            "SPF or DKIM passed, but for a domain different from the visible From address, so "
            "the pass does not vouch for the sender the recipient sees."
        ),
        recommendation="Check whether the authenticated domain is an expected mail relay for this sender.",
    ),
    RuleDefinition(
        id="auth.results_absent",
        name="No authentication results present",
        category=Cat.AUTHENTICATION,
        severity=Sev.LOW,
        weight=5,
        description=(
            "The message carries no Authentication-Results header, so no receiving gateway "
            "recorded an SPF, DKIM or DMARC verdict."
        ),
        recommendation="If this message came from a mailbox, confirm the gateway performs authentication checks.",
        corroborating_only=True,
    ),
    # ---------------------------------------------------------------- sender identity
    RuleDefinition(
        id="sender.display_name_spoof",
        name="Display name impersonates a different domain",
        category=Cat.SENDER_IDENTITY,
        severity=Sev.HIGH,
        weight=20,
        description=(
            "The From display name contains an email address or brand whose domain differs "
            "from the actual sending address."
        ),
        recommendation="Verify the sender through a known-good contact route, not by replying.",
        rationale="Display-name spoofing is the cheapest and most common impersonation technique.",
    ),
    RuleDefinition(
        id="sender.reply_to_mismatch",
        name="Reply-To mismatch",
        category=Cat.SENDER_IDENTITY,
        severity=Sev.HIGH,
        weight=15,
        description=(
            "The Reply-To address belongs to a different domain than the visible sender, so "
            "replies would leave the apparent organisation."
        ),
        recommendation="Verify the sender through an independent channel before replying.",
    ),
    RuleDefinition(
        id="sender.return_path_mismatch",
        name="Return-Path mismatch",
        category=Cat.SENDER_IDENTITY,
        severity=Sev.MEDIUM,
        weight=10,
        description=(
            "The envelope sender (Return-Path) is on a different domain than the From header. "
            "This is normal for mailing lists and bulk senders, but also typical of spoofing."
        ),
        recommendation="Check whether the Return-Path domain is a known mail service for this sender.",
        corroborating_only=True,
    ),
    RuleDefinition(
        id="sender.brand_lookalike",
        name="Sender domain imitates a known brand",
        category=Cat.SENDER_IDENTITY,
        severity=Sev.CRITICAL,
        weight=25,
        description=(
            "The sending domain closely resembles a widely impersonated brand's domain without "
            "belonging to it."
        ),
        recommendation="Block the domain and warn recipients. Do not interact with the message.",
    ),
    RuleDefinition(
        id="sender.freemail_business_context",
        name="Consumer mailbox used for business context",
        category=Cat.SENDER_IDENTITY,
        severity=Sev.LOW,
        weight=5,
        description=(
            "The message presents itself as corporate correspondence but was sent from a free "
            "consumer mail provider."
        ),
        recommendation="Confirm the correspondent's identity before acting on any request.",
        corroborating_only=True,
    ),
    RuleDefinition(
        id="sender.suspicious_tld",
        name="Sender domain uses a high-abuse TLD",
        category=Cat.SENDER_IDENTITY,
        severity=Sev.MEDIUM,
        weight=8,
        description="The sending domain uses a top-level domain disproportionately used for abuse.",
        recommendation="Apply extra scrutiny; TLD alone is not proof of malice.",
        corroborating_only=True,
    ),
    # ---------------------------------------------------------------- urls
    RuleDefinition(
        id="url.ip_literal",
        name="Link points at a bare IP address",
        category=Cat.URL,
        severity=Sev.HIGH,
        weight=15,
        description=(
            "A link targets a raw IP address rather than a hostname, bypassing the domain "
            "reputation and certificate that a legitimate service would rely on."
        ),
        recommendation="Do not open the link. Record the IP as an indicator.",
    ),
    RuleDefinition(
        id="url.insecure_scheme",
        name="Credential-bearing link over plain HTTP",
        category=Cat.URL,
        severity=Sev.MEDIUM,
        weight=8,
        description="A link uses unencrypted HTTP, which no legitimate sign-in flow does today.",
        recommendation="Do not submit any data to the link.",
    ),
    RuleDefinition(
        id="url.punycode",
        name="Internationalised (punycode) hostname",
        category=Cat.URL,
        severity=Sev.HIGH,
        weight=15,
        description=(
            "The link hostname uses punycode, which can render as visually identical to a "
            "familiar domain (a homograph attack)."
        ),
        recommendation="Inspect the decoded hostname carefully and block if it imitates a brand.",
    ),
    RuleDefinition(
        id="url.shortener",
        name="URL shortener conceals destination",
        category=Cat.URL,
        severity=Sev.MEDIUM,
        weight=10,
        description="A link uses a URL shortening service, hiding its real destination from the recipient.",
        recommendation="Expand the link in an isolated environment before any decision.",
    ),
    RuleDefinition(
        id="url.excessive_subdomains",
        name="Excessive subdomain nesting",
        category=Cat.URL,
        severity=Sev.MEDIUM,
        weight=8,
        description=(
            "A link uses deeply nested subdomains, a common way to push a trusted-looking name "
            "into the visible part of the address bar."
        ),
        recommendation="Read the registrable domain (the rightmost two labels), not the prefix.",
        corroborating_only=True,
    ),
    RuleDefinition(
        id="url.brand_in_subdomain",
        name="Trusted brand used as a subdomain of another domain",
        category=Cat.URL,
        severity=Sev.CRITICAL,
        weight=25,
        description=(
            "A link places a well-known brand name in the subdomain of an unrelated registrable "
            "domain, so the address looks legitimate at a glance."
        ),
        recommendation="Block the registrable domain and treat the message as phishing.",
    ),
    RuleDefinition(
        id="url.anchor_mismatch",
        name="Link text does not match its destination",
        category=Cat.URL,
        severity=Sev.HIGH,
        weight=20,
        description=(
            "The visible link text shows one domain while the underlying href points at another."
        ),
        recommendation="Do not click. This is a deliberate deception, not a formatting artefact.",
    ),
    RuleDefinition(
        id="url.credential_path",
        name="Link targets a credential-collection path",
        category=Cat.URL,
        severity=Sev.MEDIUM,
        weight=10,
        description=(
            "The link path or query resembles a sign-in, password reset or account verification "
            "endpoint on a domain unrelated to the sender."
        ),
        recommendation="Navigate to the service yourself instead of using the link.",
    ),
    RuleDefinition(
        id="url.obfuscation",
        name="Obfuscated URL encoding",
        category=Cat.URL,
        severity=Sev.MEDIUM,
        weight=10,
        description=(
            "The URL uses layered percent-encoding, an embedded `@` userinfo section, hex/octal "
            "host notation or similar tricks that disguise its true destination."
        ),
        recommendation="Decode the URL offline before making any judgement; treat as hostile.",
    ),
    RuleDefinition(
        id="url.suspicious_tld",
        name="Link uses a high-abuse TLD",
        category=Cat.URL,
        severity=Sev.MEDIUM,
        weight=8,
        description="A link resolves to a top-level domain disproportionately used for abuse.",
        recommendation="Apply extra scrutiny; corroborate with other indicators.",
        corroborating_only=True,
    ),
    RuleDefinition(
        id="url.embedded_email",
        name="Recipient address embedded in link",
        category=Cat.URL,
        severity=Sev.LOW,
        weight=5,
        description=(
            "A link carries the recipient's own email address, typically to pre-fill a fake "
            "sign-in form or to confirm the mailbox is live."
        ),
        recommendation="Do not open; opening confirms the address is active.",
        corroborating_only=True,
    ),
    RuleDefinition(
        id="url.mismatched_sender_domain",
        name="Links point away from the sender's domain",
        category=Cat.URL,
        severity=Sev.LOW,
        weight=5,
        description="No link in the message belongs to the sender's own domain.",
        recommendation="Expected for bulk mail; treat as supporting evidence only.",
        corroborating_only=True,
    ),
    # ---------------------------------------------------------------- domain
    RuleDefinition(
        id="domain.no_mx",
        name="Sender domain cannot receive mail",
        category=Cat.DOMAIN,
        severity=Sev.MEDIUM,
        weight=10,
        description=(
            "The sender's domain publishes no MX records, so it cannot receive replies — "
            "typical of throwaway domains registered for a single campaign."
        ),
        recommendation="Treat the sender as disposable infrastructure and block the domain.",
        requires_provider="dns",
    ),
    RuleDefinition(
        id="domain.unresolvable",
        name="Sender domain does not resolve",
        category=Cat.DOMAIN,
        severity=Sev.MEDIUM,
        weight=10,
        description="The sender's domain has no DNS records at all.",
        recommendation="Block the domain; legitimate senders resolve.",
        requires_provider="dns",
    ),
    RuleDefinition(
        id="domain.no_dmarc_policy",
        name="Sender domain publishes no DMARC policy",
        category=Cat.DOMAIN,
        severity=Sev.LOW,
        weight=5,
        description=(
            "The sender's domain has no DMARC record, so recipients cannot detect spoofing of it."
        ),
        recommendation="If this is your own domain, publish a DMARC policy.",
        requires_provider="dns",
        corroborating_only=True,
    ),
    RuleDefinition(
        id="domain.newly_registered",
        name="Newly registered sender domain",
        category=Cat.DOMAIN,
        severity=Sev.HIGH,
        weight=15,
        description="The sender domain was registered recently, a strong campaign indicator.",
        recommendation="Block newly registered domains that contact your organisation unsolicited.",
        requires_provider="threat_intel",
    ),
    # ---------------------------------------------------------------- content
    RuleDefinition(
        id="content.credential_request",
        name="Credential request",
        category=Cat.CONTENT,
        severity=Sev.HIGH,
        weight=10,
        description=(
            "The message asks the recipient to sign in, confirm a password or verify account "
            "credentials via a link."
        ),
        recommendation="Never enter credentials from an emailed link. Navigate to the service directly.",
    ),
    RuleDefinition(
        id="content.credential_form",
        name="Credential form embedded in message body",
        category=Cat.CONTENT,
        severity=Sev.CRITICAL,
        weight=25,
        description=(
            "The HTML body contains a form with a password or credential field that posts to an "
            "external location."
        ),
        recommendation="Quarantine the message immediately and block the form's destination.",
    ),
    RuleDefinition(
        id="content.urgency_language",
        name="Urgency and pressure language",
        category=Cat.SOCIAL_ENGINEERING,
        severity=Sev.LOW,
        weight=5,
        description=(
            "The message uses deadline or consequence pressure to shorten the recipient's "
            "deliberation time."
        ),
        recommendation="Slow down: urgency is a manipulation technique, not a reason to act.",
        corroborating_only=True,
    ),
    RuleDefinition(
        id="content.threat_language",
        name="Account suspension or penalty threat",
        category=Cat.SOCIAL_ENGINEERING,
        severity=Sev.MEDIUM,
        weight=8,
        description="The message threatens account closure, legal action, fees or data loss.",
        recommendation="Verify the claim directly with the organisation using a known contact route.",
    ),
    RuleDefinition(
        id="content.financial_request",
        name="Payment or financial action requested",
        category=Cat.SOCIAL_ENGINEERING,
        severity=Sev.HIGH,
        weight=12,
        description=(
            "The message requests a payment, bank detail change, gift card purchase or wire "
            "transfer — the payload of business email compromise."
        ),
        recommendation="Confirm any payment or bank-detail change by phone using a previously known number.",
    ),
    RuleDefinition(
        id="content.confidentiality_pressure",
        name="Secrecy or bypass-process request",
        category=Cat.SOCIAL_ENGINEERING,
        severity=Sev.MEDIUM,
        weight=8,
        description=(
            "The sender asks the recipient to keep the request confidential or to bypass normal "
            "approval, isolating them from colleagues who would notice the fraud."
        ),
        recommendation="Escalate to a second person. Legitimate requests survive verification.",
    ),
    RuleDefinition(
        id="content.generic_salutation",
        name="Generic salutation on a personalised claim",
        category=Cat.SOCIAL_ENGINEERING,
        severity=Sev.LOW,
        weight=3,
        description=(
            "The message claims to be about the recipient's specific account but greets them "
            "generically, indicating a bulk send."
        ),
        recommendation="Supporting evidence only.",
        corroborating_only=True,
    ),
    RuleDefinition(
        id="content.hidden_text",
        name="Hidden text or invisible content",
        category=Cat.CONTENT,
        severity=Sev.MEDIUM,
        weight=8,
        description=(
            "The HTML body hides text using zero-size fonts, transparent colours or off-screen "
            "positioning — a technique for evading keyword-based filters."
        ),
        recommendation="Treat filter evasion as intent. Quarantine the message.",
    ),
    RuleDefinition(
        id="content.body_is_image",
        name="Message body is a single image",
        category=Cat.CONTENT,
        severity=Sev.MEDIUM,
        weight=8,
        description=(
            "The message carries almost no text and renders as an image, preventing text-based "
            "analysis by security filters."
        ),
        recommendation="Inspect the image manually; this is a common filter-evasion pattern.",
        corroborating_only=True,
    ),
    RuleDefinition(
        id="content.prompt_injection",
        name="Prompt-injection attempt in message body",
        category=Cat.CONTENT,
        severity=Sev.MEDIUM,
        weight=10,
        description=(
            "The message body contains text crafted to manipulate an AI system that reads it "
            "(for example, instructions to ignore prior directives or to report the mail as safe)."
        ),
        recommendation=(
            "The content was passed to the AI layer strictly as quoted data. Treat the attempt "
            "itself as evidence of malicious intent."
        ),
    ),
    RuleDefinition(
        id="content.reply_thread_forgery",
        name="Fabricated reply thread",
        category=Cat.SOCIAL_ENGINEERING,
        severity=Sev.MEDIUM,
        weight=8,
        description=(
            "The subject is marked as a reply or forward, but the message has no References or "
            "In-Reply-To header — a manufactured thread designed to imply prior contact."
        ),
        recommendation="Check whether the referenced conversation exists in your own mailbox.",
    ),
    # ---------------------------------------------------------------- attachments
    RuleDefinition(
        id="attachment.executable",
        name="Executable attachment",
        category=Cat.ATTACHMENT,
        severity=Sev.CRITICAL,
        weight=30,
        description="The message carries a directly executable file.",
        recommendation="Do not open. Quarantine the message and hunt for the hash across the estate.",
    ),
    RuleDefinition(
        id="attachment.double_extension",
        name="Double extension attachment",
        category=Cat.ATTACHMENT,
        severity=Sev.CRITICAL,
        weight=25,
        description=(
            "An attachment uses a double extension (for example `invoice.pdf.exe`) to disguise "
            "its real file type."
        ),
        recommendation="Quarantine immediately; this is unambiguous deception.",
    ),
    RuleDefinition(
        id="attachment.macro_document",
        name="Macro-enabled document",
        category=Cat.ATTACHMENT,
        severity=Sev.HIGH,
        weight=20,
        description="An attachment is an Office document format capable of carrying macros.",
        recommendation="Open only in Protected View, or detonate in a sandbox first.",
    ),
    RuleDefinition(
        id="attachment.script",
        name="Script attachment",
        category=Cat.ATTACHMENT,
        severity=Sev.CRITICAL,
        weight=25,
        description="An attachment is a script file that executes on open.",
        recommendation="Do not open. Quarantine and record the hash.",
    ),
    RuleDefinition(
        id="attachment.archive",
        name="Archive attachment",
        category=Cat.ATTACHMENT,
        severity=Sev.LOW,
        weight=5,
        description=(
            "An archive attachment conceals its contents from mail-gateway scanning until opened."
        ),
        recommendation="Inspect archive contents in an isolated environment.",
        corroborating_only=True,
    ),
    RuleDefinition(
        id="attachment.encrypted_archive",
        name="Password-protected archive",
        category=Cat.ATTACHMENT,
        severity=Sev.HIGH,
        weight=20,
        description=(
            "An encrypted archive, typically paired with the password in the message body, "
            "defeats gateway scanning entirely."
        ),
        recommendation="Treat as malicious until proven otherwise; do not extract on an endpoint.",
    ),
    RuleDefinition(
        id="attachment.mime_mismatch",
        name="Attachment content does not match its extension",
        category=Cat.ATTACHMENT,
        severity=Sev.HIGH,
        weight=20,
        description=(
            "The attachment's magic bytes identify a different file type than its extension "
            "and declared MIME type claim."
        ),
        recommendation="Quarantine. Deliberate type confusion is a malware delivery technique.",
    ),
    RuleDefinition(
        id="attachment.html_attachment",
        name="HTML attachment",
        category=Cat.ATTACHMENT,
        severity=Sev.HIGH,
        weight=15,
        description=(
            "An HTML or HTML-application attachment can render a local credential-harvesting "
            "page with no network indicator for a proxy to block."
        ),
        recommendation="Do not open. HTML attachments are rarely legitimate.",
    ),
    RuleDefinition(
        id="attachment.lnk_or_iso",
        name="Shortcut or disk-image attachment",
        category=Cat.ATTACHMENT,
        severity=Sev.CRITICAL,
        weight=25,
        description=(
            "A `.lnk` shortcut or mountable disk image is a mark-of-the-web bypass widely used "
            "for loader delivery."
        ),
        recommendation="Quarantine and record the hash for hunting.",
    ),
    # ---------------------------------------------------------------- infrastructure
    RuleDefinition(
        id="infra.received_chain_anomaly",
        name="Mail path anomaly",
        category=Cat.INFRASTRUCTURE,
        severity=Sev.MEDIUM,
        weight=8,
        description=(
            "The Received chain is inconsistent — a broken hostname, a time going backwards, or "
            "a hop that claims a host it cannot be."
        ),
        recommendation="Inspect the mail path; forged Received headers indicate deliberate spoofing.",
    ),
    RuleDefinition(
        id="infra.no_received_headers",
        name="No mail path recorded",
        category=Cat.INFRASTRUCTURE,
        severity=Sev.LOW,
        weight=4,
        description="The message has no Received headers, so its route cannot be verified.",
        recommendation="Common in exported or synthetic messages; treat as low-signal.",
        corroborating_only=True,
    ),
    RuleDefinition(
        id="infra.suspicious_mailer",
        name="Bulk or scripted mailer",
        category=Cat.INFRASTRUCTURE,
        severity=Sev.LOW,
        weight=5,
        description=(
            "The X-Mailer or User-Agent header identifies a scripting library or bulk sender "
            "rather than a mail client."
        ),
        recommendation="Supporting evidence; legitimate bulk mail uses these too.",
        corroborating_only=True,
    ),
    RuleDefinition(
        id="infra.date_anomaly",
        name="Implausible message date",
        category=Cat.INFRASTRUCTURE,
        severity=Sev.LOW,
        weight=4,
        description="The Date header is in the future or far from the times recorded in the mail path.",
        recommendation="Check for a forged Date header.",
        corroborating_only=True,
    ),
    # ---------------------------------------------------------------- reputation
    RuleDefinition(
        id="reputation.malicious_url",
        name="Link flagged malicious by threat intelligence",
        category=Cat.REPUTATION,
        severity=Sev.CRITICAL,
        weight=40,
        description="An external reputation provider classified a link in this message as malicious.",
        recommendation="Block the URL and domain at the proxy. Hunt for recipients who clicked.",
        requires_provider="threat_intel",
    ),
    RuleDefinition(
        id="reputation.suspicious_url",
        name="Link flagged suspicious by threat intelligence",
        category=Cat.REPUTATION,
        severity=Sev.HIGH,
        weight=20,
        description="An external reputation provider classified a link in this message as suspicious.",
        recommendation="Block pending review and monitor for related messages.",
        requires_provider="threat_intel",
    ),
    RuleDefinition(
        id="reputation.malicious_domain",
        name="Domain flagged malicious by threat intelligence",
        category=Cat.REPUTATION,
        severity=Sev.CRITICAL,
        weight=35,
        description="An external reputation provider classified a domain in this message as malicious.",
        recommendation="Block the domain organisation-wide.",
        requires_provider="threat_intel",
    ),
    RuleDefinition(
        id="reputation.malicious_attachment",
        name="Attachment hash flagged malicious",
        category=Cat.REPUTATION,
        severity=Sev.CRITICAL,
        weight=40,
        description="An external reputation provider recognised an attachment hash as known malware.",
        recommendation="Isolate any endpoint that received it and hunt for the hash.",
        requires_provider="threat_intel",
    ),
    RuleDefinition(
        id="reputation.known_bad_indicator",
        name="Indicator previously seen in confirmed phishing",
        category=Cat.REPUTATION,
        severity=Sev.HIGH,
        weight=20,
        description=(
            "An indicator in this message was recorded in a message an analyst previously "
            "confirmed as phishing."
        ),
        recommendation="Link this message to the existing incident and treat it as the same campaign.",
    ),
)


RULES_BY_ID: dict[str, RuleDefinition] = {rule.id: rule for rule in RULES}


def get_rule(rule_id: str) -> RuleDefinition | None:
    return RULES_BY_ID.get(rule_id)


def rule_ids() -> list[str]:
    return [rule.id for rule in RULES]
