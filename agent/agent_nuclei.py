"""Agent implementation for nuclei scanner."""

import base64
import concurrent.futures
import dataclasses
import email.utils
import hashlib
import ipaddress
import json
import logging
import pathlib
import re
import subprocess
import tempfile
import threading
import time
from os import path
from typing import Any, cast
from urllib import parse

import requests
from ostorlab.agent import agent
from ostorlab.agent import definitions as agent_definitions
from ostorlab.agent.kb import kb
from ostorlab.agent.message import message as m
from ostorlab.agent.mixins import agent_persist_mixin, agent_report_vulnerability_mixin
from ostorlab.runtimes import definitions as runtime_definitions
from rich import logging as rich_logging

from agent import formatters, helpers
from agent.vpn import wg_vpn

FINDING_MAX_SIZE = 4096
MAX_REPORTED_EXTRACTED_VALUES = 10

logging.basicConfig(
    format="%(message)s",
    datefmt="[%X]",
    handlers=[rich_logging.RichHandler(rich_tracebacks=True)],
    level="INFO",
    force=True,
)
logger = logging.getLogger(__name__)

OUTPUT_PATH = "/tmp/result_nuclei.json"
RESOLV_CONF_PATH = pathlib.Path("/etc/resolv.conf")
RESOLVERS_PATH = pathlib.Path("/tmp/nuclei_resolvers.txt")
DNS_PORT = 53

SCHEME_TO_PORT = {"http": 80, "https": 443}


def write_system_resolvers(
    resolv_conf_path: pathlib.Path | None = None,
    resolvers_path: pathlib.Path | None = None,
) -> str | None:
    """Write the container's IPv4 nameservers to a nuclei resolvers file.

    Without `-r`, nuclei's DNS templates query its built-in public resolvers (1.1.1.1,
    8.8.8.8, ...) directly, which the scan firewall's allow-only mode rejects. Its other
    lookups already prefer the container's resolvers.

    Args:
        resolv_conf_path: Path of the resolv.conf file to read, RESOLV_CONF_PATH by default.
        resolvers_path: Path of the resolvers file to write, RESOLVERS_PATH by default.

    Returns:
        The path of the resolvers file, or None when there is no IPv4 nameserver, in which
        case nuclei keeps its default resolvers.
    """
    resolv_conf_path = resolv_conf_path or RESOLV_CONF_PATH
    resolvers_path = resolvers_path or RESOLVERS_PATH
    try:
        lines = resolv_conf_path.read_text().splitlines()
    except OSError:
        return None
    resolvers: list[str] = []
    for line in lines:
        parts = line.split()
        if len(parts) < 2 or parts[0] != "nameserver":
            continue
        try:
            address = ipaddress.ip_address(parts[1])
        except ValueError:
            continue
        resolver = f"{address}:{DNS_PORT}"
        if address.version == 4 and resolver not in resolvers:
            resolvers.append(resolver)
    if len(resolvers) == 0:
        return None
    resolvers_path.write_text("\n".join(resolvers) + "\n")
    return str(resolvers_path)


NUCLEI_RISK_MAPPING = {
    "critical": agent_report_vulnerability_mixin.RiskRating.CRITICAL,
    "high": agent_report_vulnerability_mixin.RiskRating.HIGH,
    "medium": agent_report_vulnerability_mixin.RiskRating.MEDIUM,
    "low": agent_report_vulnerability_mixin.RiskRating.LOW,
    "info": agent_report_vulnerability_mixin.RiskRating.INFO,
    "unknown": agent_report_vulnerability_mixin.RiskRating.INFO,
}

STORAGE_NAME = "agent_nuclei"
MAX_TARGETS_COMMAND_LINE = 10
IPV4_CIDR_LIMIT = 16
IPV6_CIDR_LIMIT = 112
TEMPLATE_DOWNLOAD_WORKERS = 16
TEMPLATE_DOWNLOAD_TIMEOUT_SECONDS = 60
TEMPLATE_DOWNLOAD_RETRIES = 2
TEMPLATE_DOWNLOAD_BACKOFF_SECONDS = 2
DEFAULT_MAX_HOST_ERROR = 10
DEFAULT_REQUEST_TIMEOUT_SECONDS = 7
DEFAULT_REQUEST_RETRIES = 1
NUCLEI_TIMEOUT_MINUTES = 30
NUCLEI_TIMEOUT_SECONDS = NUCLEI_TIMEOUT_MINUTES * 60

# Known false-positive (template-id, matcher-name) pairs. Some upstream nuclei templates match
# generic page content on any host (e.g. any HTML form, or a common server banner), including
# third-party pages the scan reaches through redirects. Such a match is not a signal about the
# scanned asset, so the finding is suppressed agent-side. matcher-name is None for templates
# whose matcher is unnamed (nuclei omits it from the JSON output in silent mode).
# CVE-2026-111497 (node2shell) infers a Brotli decoder from response differences between control
# requests, which a static host or a CDN that never reads the request body also produces.
# CVE-2026-105519 (IIS path-traversal RCE) only compares status codes across probe paths,
# including a malformed `(X(A))` cookieless path; a healthy IIS/ASP.NET server that rejects the
# malformed path with 400 and serves another baseline produces the same delta without any
# exploit signature (no leaked file, execution marker or success status), so every match of the
# template is a false positive.
# CVE-2022-44727 trusts a weak lgcookieslaw fingerprint and a single slow request.
# dns-waf-detect's cloudflare matcher fires whenever the DNS answer carries a Cloudflare
# nameserver (`ns.cloudflare.com`), which only shows that Cloudflare is the authoritative DNS
# host and says nothing about a web application firewall being active.
# google-client-id flags Google OAuth client IDs, which are public identifiers by design (they are
# sent to browsers in OAuth redirects and shipped in client-side code); the credential that must
# stay secret is the OAuth client secret, detected by a separate template.
# unauthenticated-popup-upload does a single GET of an upload popup page and equates a 200 response
# with the page's presence to an unauthenticated file-upload capability, without ever performing an
# upload or checking authentication; a popup page existing (here an OutSystems RichWidgets
# component) says nothing about whether files can be uploaded without a session.
# addeventlistener-detect is a presence heuristic: its regex matches any `addEventListener(...)`
# call in a JS body. addEventListener is used by essentially all JavaScript, so the template fires
# on benign third-party library code (e.g. Arkose Labs api.js) with no DOM sink, tainted source or
# attacker-controlled message handler, i.e. no actual DOM-based XSS data flow.
# apple-app-site-association and assetlinks-detect report the mere presence of a well-known public
# association file (Apple AASA / Android Digital Asset Links) on any host the scan reaches,
# including third-party hosts, with no ownership check. Both files are served publicly by design
# and contain only public identifiers (app IDs, deep-link paths, package names, certificate
# fingerprints), never a secret, so their presence is not a security finding about the scanned
# asset.
# fastly-debug-headers reports Fastly-Debug-* response headers that appear only because the
# template itself sends `Fastly-Debug: 1`. Fastly documents those headers as opt-in debug metadata
# (cache path, TTL, content digest, cache node identity); none is a secret and their presence only
# shows that the request asked for debugging, so every matcher of the template is a false positive.
# CVE-2026-109618 (PHP2Shell) is a version-heuristic template: its `version-eol-branch` matcher
# fires whenever the disclosed PHP version is end-of-life (major < 8 or 8.0/8.1), but the template
# only reaches that matcher when no memory-exhaustion/OOM crash was observed (`!matchedPHPError`),
# so an EOL version match labels an unsupported PHP branch as an active crash without any evidence
# of the longjmp/OOM condition or exploit success. The active-crash claim is not supported by the
# stored evidence.
# waf-detect's apachegeneric matcher fires on generic Apache page content -- the word `apache`, a
# `you don't have permission to access` / `was not found on this server` phrase, an Apache server
# signature, or a bare `<title>403 Forbidden</title>` -- which any Apache-hosted server or
# framework error page (e.g. a Django CSRF rejection served by uvicorn) produces and which says
# nothing about a web application firewall. Real Apache WAFs (mod_security) are caught by the
# template's separate modsecurity matcher.
KNOWN_FP_MATCHERS: set[tuple[str, str | None]] = {
    ("form-detection", None),
    ("google-client-id", None),
    ("unauthenticated-popup-upload", None),
    ("addeventlistener-detect", None),
    ("apple-app-site-association", None),
    ("assetlinks-detect", None),
    ("fastly-debug-headers", "fastly-debug-path"),
    ("fastly-debug-headers", "fastly-debug-ttl"),
    ("fastly-debug-headers", "fastly-debug-digest"),
    ("CVE-2026-111497", None),
    ("CVE-2026-105519", None),
    ("CVE-2026-109618", "version-eol-branch"),
    ("CVE-2022-44727", "lglaw-v1-sqli"),
    ("CVE-2022-44727", "lglaw-v2-sqli"),
    ("dns-waf-detect", "cloudflare"),
    ("waf-detect", "apachegeneric"),
}

# Upstream nuclei discovery/fingerprint templates whose matches are passive reconnaissance and
# never demonstrate a vulnerability. Their info-severity output only states the presence of
# infrastructure or public metadata, so every matcher of these templates is a false positive and
# the whole template-id is suppressed regardless of its (named or unnamed) matcher:
# - ptr-fingerprint: reports any reverse-DNS PTR record.
# - aws-detect: fingerprints AWS usage from AWS response headers (CloudFront, ALB, API Gateway,
#   ...); the CWE-200 label misrepresents infrastructure detection as information exposure.
# - ssl-issuer: extracts the TLS certificate issuer organisation.
# - aaaa-fingerprint: reports any IPv6 AAAA DNS record.
# - dns-saas-service-detection: reports any CNAME pointing to a SaaS/CDN provider.
# - ssh-server-enumeration: extracts the SSH server version banner.
# - ssl-dns-names: extracts the TLS certificate Subject Alternative Names.
# - txt-fingerprint: reports any DNS TXT record and its values.
KNOWN_FP_TEMPLATE_IDS: set[str] = {
    "ptr-fingerprint",
    "aws-detect",
    "ssl-issuer",
    "aaaa-fingerprint",
    "dns-saas-service-detection",
    "ssh-server-enumeration",
    "ssl-dns-names",
    "txt-fingerprint",
}

# The upstream self-signed-ssl template reports a certificate as self-signed whenever the
# `self_signed` handshake flag is true. On a bare-IP TLS handshake there is no hostname to use as
# SNI, so a server presents its default fallback certificate; large CDN/frontend IPs (Google's
# 74.125.0.0/16, etc.) answer with a self-signed certificate that is not the service's real,
# CA-issued one. Such a finding is an artifact of IP scanning, so it is suppressed agent-side for
# bare-IP targets only. Domain targets use the hostname as SNI and keep genuine self-signed
# certificates reported.
SELF_SIGNED_SSL_TEMPLATE_ID = "self-signed-ssl"

# Upstream cookie-attribute templates (missing-cookie-samesite-strict, cookies-without-secure,
# cookies-without-httponly) treat any Set-Cookie seen on a scanned host as an application session
# cookie. They also flag infrastructure cookies (Cloudflare/Google load-balancer bot cookies) and
# expired cookie-deletion directives, which are not application session cookies, so those findings
# are suppressed agent-side when the response carries no application cookie.
COOKIE_ATTRIBUTE_TEMPLATE_IDS = {
    "missing-cookie-samesite-strict",
    "cookies-without-secure",
    "cookies-without-httponly",
}

# The upstream s3-detect template fires on the generic AWS error-code regex
# `InvalidURI|InvalidArgument|NoSuchBucket` OR on S3-specific headers. Those error codes are also
# returned by other AWS services (CloudFront returns InvalidURI for a malformed path like `/%c0`),
# so a response that matches only the error-code regex and carries no S3 header marker is not an
# S3 bucket and is reported as one. Such a finding is a false positive and is suppressed.
S3_DETECT_TEMPLATE_ID = "s3-detect"

# The upstream weak-csp-detect template's `unsafe-script-src` and `unsafe-default-src` matchers
# fire on a CSP directive that contains `unsafe-inline`/`unsafe-eval`/`unsafe-hashes`, a bare
# any-origin `*`, `data:` or `blob:`. Their regex also matches a `*` inside a subdomain-scoped
# wildcard (e.g. `*.arkoselabs.com`), which does not let scripts load from any origin, so a policy
# whose only flagged sources are such subdomain wildcards is reported as weak without an unsafe
# keyword. Only those two matchers share the bug; the `missing-script-src`/`missing-object-src`
# matchers of the same template are left alone.
WEAK_CSP_DETECT_TEMPLATE_ID = "weak-csp-detect"
WEAK_CSP_UNSAFE_MATCHERS = {"unsafe-script-src", "unsafe-default-src"}

# A Cloudflare challenge/error page is shared edge infrastructure, not the scanned application.
# The weak-csp-detect template evaluates the Content-Security-Policy header on that error page and
# attributes Cloudflare's policy to the customer origin. A response is recognized as a Cloudflare
# challenge page only when Cloudflare identifies itself in the `Server` header on an error response
# and either the `Cf-Mitigated` header marks a challenge or the 403 body is a known challenge
# interstitial (`Redirecting to #<id>` or the "Just a moment..." / "Attention Required!" page). A
# weak policy on a genuine application response keeps its finding reported.
CLOUDFLARE_SERVER_HEADER_VALUE = "cloudflare"
CLOUDFLARE_MITIGATED_HEADER = "cf-mitigated"
CLOUDFLARE_CHALLENGE_BODY_RE = re.compile(
    r"redirecting to #[0-9a-f]{32}", re.IGNORECASE
)
CLOUDFLARE_CHALLENGE_BODY_MARKERS = (
    "just a moment...",
    "attention required! | cloudflare",
)

# The upstream csp-script-src-wildcard template's regex matches any `*` inside the `script-src`
# directive, including subdomain-scoped wildcards (`*.arkoselabs.com`) and port wildcards
# (`127.0.0.1:*`) that do not let scripts load from any origin. A finding whose script-src
# directive has no any-origin host wildcard is a false positive and is suppressed.
CSP_SCRIPT_SRC_WILDCARD_TEMPLATE_ID = "csp-script-src-wildcard"

# The upstream csp-report-only-only template flags any response carrying a
# Content-Security-Policy-Report-Only header without an enforcing Content-Security-Policy header,
# including a redirect response. A redirect has no document content to protect, and a CSP
# delivered on a redirect is not applied to the followed resource, so the absence of an enforcing
# policy on the redirect itself does not show missing XSS mitigation. Such a finding is a false
# positive and is suppressed only on redirect responses; a content response carrying only a
# report-only policy keeps its finding reported.
CSP_REPORT_ONLY_ONLY_TEMPLATE_ID = "csp-report-only-only"
HTTP_REDIRECT_STATUS_CODES = {301, 302, 303, 307, 308}

# The upstream missing-sri template reports any HTML response that loads an external script or
# stylesheet without a Subresource Integrity (SRI) attribute. When a scanned host sits behind AWS
# WAF, the WAF answers the probe with its own CAPTCHA/challenge interstitial instead of the
# application's page: the response carries the `X-Amzn-Waf-Action` header (e.g. `captcha`) and
# loads AWS-owned anti-bot scripts (`challenge.js`/`captcha.js` from `*.awswaf.com`). Those scripts
# are not the application's assets and the application page was never served, so a missing-SRI
# finding on such a response is a false positive and is suppressed. The template does also match a
# genuine application page missing SRI, so the suppression is scoped to responses that carry the
# AWS WAF action header with an interstitial value.
MISSING_SRI_TEMPLATE_ID = "missing-sri"
AWS_WAF_ACTION_HEADER = "x-amzn-waf-action"
AWS_WAF_INTERSTITIAL_ACTIONS = {"captcha", "challenge"}

# The generic-tokens template also matches ordinary resource names such as
# image_key="nuds_flags_morocco". Identifier shape alone cannot distinguish a
# password from a resource, so only this known flag-resource namespace is benign.
# Keep credential prefixes reportable before checking the resource pattern.
GENERIC_TOKENS_TEMPLATE_ID = "generic-tokens"
KNOWN_CREDENTIAL_PREFIXES = (
    "sk_test_",
    "sk_live_",
    "rk_live_",
    "pk_live_",
    "ghp_",
    "github_pat_",
    "glpat-",
    "xoxb-",
    "akia",
    "eyj",
    "sg.",
)
BENIGN_FLAG_RESOURCE_RE = re.compile(r"nuds_flags_[a-z]+", re.IGNORECASE)

# The upstream http-missing-security-headers template reports the absence of a security header
# (content-security-policy, strict-transport-security, ...) whenever the header is absent from the
# response, whatever the HTTP status. An error/rate-limit page (4xx/5xx, e.g. 429) is served by the
# edge/CDN rather than by the application, so a missing header on it does not reflect the
# application's header posture and the finding is a false positive. The suppression is scoped to
# error responses; a successful (2xx) application page keeps its finding reported.
HTTP_MISSING_SECURITY_HEADERS_TEMPLATE_ID = "http-missing-security-headers"

# The upstream http-missing-security-headers template also reports the absence of the
# Strict-Transport-Security (HSTS) header on plaintext HTTP responses. Browsers ignore HSTS on
# non-TLS responses (RFC 6797: a user agent only processes HSTS received over a secure
# connection), so requiring HSTS over an http:// connection is meaningless and the finding is a
# false positive. The suppression is scoped to the strict-transport-security matcher on a
# plaintext HTTP scheme; an https:// response missing HSTS keeps its finding reported.
STRICT_TRANSPORT_SECURITY_MATCHER = "strict-transport-security"

# The upstream http-missing-security-headers template also checks each document-level security
# header (content-security-policy, cross-origin-embedder-policy, x-frame-options, ...) on ANY
# response, whatever its Content-Type. A static media response (an image/*, video/*, audio/* or
# font/* served from a CDN, e.g. image/jpeg) is never rendered as a document, so document-level
# controls have no effect on it and flagging their absence there is a false positive. The
# suppression is scoped to static media Content-Types; the strict-transport-security matcher
# (host-level, applies to the whole host regardless of Content-Type) keeps its finding reported.
# SVG is excluded because a directly navigated image/svg+xml response is an active XML document.
STATIC_MEDIA_CONTENT_TYPE_PREFIXES = ("image/", "video/", "audio/", "font/")

# The upstream http-missing-security-headers template also reports document-level header absence
# (content-security-policy, cross-origin-embedder-policy, ...) on JSON data responses, e.g. an
# application/json OTA bundle served from a CDN. A JSON data response is never rendered as a
# document, so document-level controls have no effect on it, while resource-level headers
# (x-content-type-options, cross-origin-resource-policy) and the host-level
# strict-transport-security matcher remain meaningful and keep their finding reported.
JSON_CONTENT_TYPE = "application/json"
DOCUMENT_LEVEL_SECURITY_HEADER_MATCHERS = {
    "content-security-policy",
    "permissions-policy",
    "x-frame-options",
    "x-permitted-cross-domain-policies",
    "referrer-policy",
    "cross-origin-embedder-policy",
    "cross-origin-opener-policy",
}

# The upstream weak-hsts-detect template fires on any `Strict-Transport-Security` header whose
# max-age is below one year (its matcher regex only accepts max-age < 31536000). Per RFC 6797
# section 8.4 a user agent processes only the FIRST Strict-Transport-Security header field, so a
# response that pairs a compliant one-year header with a later, weaker duplicate has an effective
# policy of one year and is not weak. Such a finding is suppressed only when the first header's
# max-age is one year or more; a genuinely weak first header keeps its finding reported.
WEAK_HSTS_DETECT_TEMPLATE_ID = "weak-hsts-detect"
ONE_YEAR_SECONDS = 31536000

# The upstream tech-detect template fingerprints a website's technology stack from the first page
# it receives (a single GET of the base URL). When a scanned host sits behind Vercel's Security
# Checkpoint, Vercel answers the probe with its own 403 bot-challenge interstitial (`Server:
# Vercel`, `X-Vercel-Mitigated: challenge`, title "Vercel Security Checkpoint"). Vercel builds that
# challenge page with Astro, so the template's `astro` matcher fires on the `data-astro-cid`
# attributes of Vercel's page rather than on the scanned application, which was never reached. Any
# technology detected on such a response is misattributed to the target, so the finding is
# suppressed when the response is a Vercel Security Checkpoint challenge page.
TECH_DETECT_TEMPLATE_ID = "tech-detect"

# The upstream CVE-2010-0738 template reports a JBoss JMX/Web Console authentication bypass when
# a probe to /web-console/ServerInfo.jsp (or /jmx-console/...) returns a differing status code for
# HEAD versus GET (e.g. HEAD=200, GET=403), assuming a JBoss deployment whose security constraint
# only enumerates GET/POST. When the scanned host sits behind Vercel's Security Checkpoint, Vercel
# answers the GET with its own 403 bot-challenge interstitial while the HEAD passes through, so the
# verb-tampering delta is the Vercel WAF's, not a JBoss web console's. The stored response is a
# Vercel challenge page (`Server: Vercel`, `X-Vercel-Mitigated: challenge`), not a JBoss page, so
# the finding is suppressed when the response is a Vercel Security Checkpoint challenge page.
JBOSS_VERB_BYPASS_TEMPLATE_ID = "CVE-2010-0738"
VERCEL_SERVER_HEADER_VALUE = "vercel"
VERCEL_MITIGATED_HEADER = "x-vercel-mitigated"

# The upstream graphql-field-suggestion template POSTs a query with a typo'd field (`directive`
# inside `__schema`) and fires when the error body contains the words `Did you mean`, whatever the
# error is. GraphQL's selection-set validation error (`Field "__schema" of type "Query" must have
# a selection of subfields. Did you mean "__schema { ... }"?`) also contains `Did you mean`, but
# its suggestion is a syntax hint (a selection set, `__schema { ... }`), not a field name, so no
# schema field name is disclosed. Such a finding is a false positive and is suppressed only when
# every `Did you mean` suggestion in the response is a selection-set syntax hint; a response that
# suggests an actual field/type/argument name (a bare identifier, e.g. `Did you mean
# "directives"?`) keeps its finding reported.
GRAPHQL_FIELD_SUGGESTION_TEMPLATE_ID = "graphql-field-suggestion"

# The upstream google-api-key template is an extractor-only template whose regex
# `AIza[0-9A-Za-z\-_]{35}` pulls any Google API key format string out of the response body.
# Google API keys are PUBLIC client identifiers: they are shipped inside client applications and
# sent to Google's own APIs as a `key=` query parameter, and access is enforced by API
# restrictions, never by the key's secrecy (the org's agent_secrets only reports a key when a
# live probe validates it, and agent_sensitive_info_detector strips `key=<AIza...>` from URLs as
# a systematic false positive). When a dynamic scan forwards the app's request URL -- which
# carries the key as a `key=` query parameter -- to nuclei, Google's error page (e.g. the 404
# page) echoes the requested URL, key included, back into the body, which the extractor then
# matches. Such a finding is a false positive and is suppressed only when every extracted key is
# the value of a `key=` query parameter of the request URL itself; a key that appears in a
# response body without being a request `key=` parameter (e.g. a server-side key exposed in a
# config dump) keeps its finding reported.
GOOGLE_API_KEY_TEMPLATE_ID = "google-api-key"

# The upstream langfuse-panel template detects a Langfuse panel from any of: a `<title>langfuse`
# body, an `x-langfuse-` response header, or (its third matcher) a 200 application/json response
# whose body contains both `"status":"OK"` and `"version"`. That third signature is a generic
# service health check -- used by countless non-Langfuse services (e.g. a Lokalise OTA health
# document) -- so a response that carries no genuine Langfuse marker does not support the
# detected-panel claim and the finding is a false positive. The suppression mirrors the bare
# health-check signature and preserves the genuine markers: a response with a `<title>langfuse`
# body or an `x-langfuse-` header keeps its finding reported.
LANGFUSE_PANEL_TEMPLATE_ID = "langfuse-panel"

# The upstream microsoft-iis-version template runs a single word matcher `IIS` over the whole
# response header block and extracts the `Server` header value. Because the matcher scans every
# header value, any occurrence of `IIS` in an unrelated header (e.g. Cloudflare's `__cf_bm` cookie
# value containing `pIISg`) makes the template claim a Microsoft IIS version detection while the
# extracted `Server` header is `cloudflare`. A genuine detection has a `Server` header carrying an
# IIS marker (e.g. `Server: Microsoft-IIS/10.0`); a response whose `Server` header is present and
# carries no IIS marker does not support the claim and is suppressed. A missing `Server` header or
# a missing/unparseable response keeps its finding reported.
MICROSOFT_IIS_VERSION_TEMPLATE_ID = "microsoft-iis-version"

# The upstream ms-front-page-misconfig template reports Microsoft FrontPage Server Extensions
# configuration files (`FPVersion=`, `vti_extenderversion:`, ...) as an exposed legacy FrontPage
# misconfiguration on old IIS servers. SharePoint Server / SharePoint Online serve the standard
# `_vti_inf.html` page with FrontPage Configuration Information by design and identify themselves
# with a `MicrosoftSharePointTeamServices` response header, so that response is a normal,
# vendor-maintained platform page rather than a legacy IIS exposure and the finding is a false
# positive. The suppression is scoped to responses carrying the SharePoint platform header; a
# genuine old-IIS FrontPage Server Extensions response without that header keeps its finding.
FRONT_PAGE_MISCONFIG_TEMPLATE_ID = "ms-front-page-misconfig"
SHAREPOINT_PLATFORM_HEADER = "microsoftsharepointteamservices"

# The upstream xss-deprecated-header template fires on any `X-XSS-Protection` header value that
# starts with `1` (its regex `(?i)x-xss-protection: 1+` with a negative `0` matcher), including
# the legacy blocking form `1; mode=block`. Modern browsers ignore the deprecated header, and the
# blocking form does not enable the filtering-based XSS the template describes; it is also
# commonly injected by CDNs such as Cloudflare rather than by the application. A non-blocking
# filtering value (e.g. `1` or `1; mode=filter`) keeps its finding reported, so the suppression is
# scoped to the exact blocking header value.
XSS_DEPRECATED_HEADER_TEMPLATE_ID = "xss-deprecated-header"
X_XSS_PROTECTION_HEADER = "x-xss-protection"


# The upstream robots-txt-endpoint template matches any 200 text/plain robots.txt containing
# `User-agent:` and extracts endpoint paths from Allow/Disallow lines. An allow-all robots.txt
# (`User-agent: *` followed by an empty `Disallow:`) matches the template without yielding any
# endpoint, so the endpoint-prober finding discloses nothing. The finding is suppressed only when
# the template matched and no endpoint was extracted; a robots.txt whose Allow/Disallow lines
# yield at least one endpoint keeps its finding reported.
ROBOTS_TXT_ENDPOINT_TEMPLATE_ID = "robots-txt-endpoint"

# The upstream cpanel-backup-exclude-exposure template reports any 200 response whose
# Content-Type is text/plain, application/octet-stream or text/x-config, whose body is longer
# than 10 bytes and which lacks HTML/JSON/XML/image markers as a publicly accessible
# cpbackup-exclude.conf. A catch-all endpoint such as icanhazip.com answers every path with a
# plain-text IP echo (its body is the caller's IP address), satisfying those conditions without
# exposing any cPanel configuration file. The suppression is scoped to responses whose body is
# a single IP address; a genuine configuration file (a list of filesystem paths) keeps its
# finding reported.
CPANEL_BACKUP_EXCLUDE_TEMPLATE_ID = "cpanel-backup-exclude-exposure"

# The upstream hotjar-rum-detect template reports any 200 or 400 response whose body contains a
# Hotjar tracking-code marker, including markers inside HTML comments. Admin-template pages ship
# commented-out example snippets (e.g. `<!-- Hotjar Tracking Code for ... -->`) that browsers do
# not execute, so a response whose only Hotjar markers are inside HTML comments is not running
# Hotjar RUM and the finding is a false positive. The suppression removes comments outside
# `<script>`/`<style>` raw-text elements and keeps the finding reported when any Hotjar marker
# remains outside a comment (including legacy-wrapped `<!-- ... -->` code inside a script);
# missing, empty or non-string responses remain reported.
HOTJAR_RUM_DETECT_TEMPLATE_ID = "hotjar-rum-detect"
_HTML_RAW_TEXT_ELEMENTS = frozenset({"script", "style"})
_HTML_TAG_NAME_RE = re.compile(r"<(/?)([A-Za-z][A-Za-z0-9:-]*)")
_HTML_RAW_TEXT_CLOSING_TAG_RES = {
    element: re.compile(rf"</{element}(?=[\s/>])", re.IGNORECASE)
    for element in _HTML_RAW_TEXT_ELEMENTS
}
HOTJAR_RUM_BODY_PATTERNS = (
    re.compile(r"h\._hjSettings\s*=\s*\{\s*hjid\s*:"),
    re.compile(r"_hjSettings\s*=\s*\{\s*hjid\s*:"),
    re.compile(
        r"<script[^>]*src=['\"][^'\"]*static\.hotjar\.com[^'\"]*['\"]",
        re.IGNORECASE,
    ),
    re.compile(
        r"<script[^>]*src=['\"][^'\"]*script\.hotjar\.com[^'\"]*['\"]",
        re.IGNORECASE,
    ),
    re.compile(r"window\.hj\s*=\s*window\.hj\s*\|\|"),
    re.compile(r"\(function\s*\([^)]*\)\s*\{[^}]*hotjar[^}]*hjid"),
)

# The upstream https-to-http-redirect template flags any https:// response whose `Location`
# header (or meta refresh body) points at an `http://` URL, without comparing hosts. A
# cross-site redirect (e.g. a bare IP answering with Google's canonical
# `Location: http://www.google.com/`) says nothing about the scanned host's own TLS/redirect
# configuration: the destination is a different service, not a downgrade of the scanned target.
# The finding is suppressed only when the http:// redirect destination belongs to a different
# site than the scanned target (a different registrable domain, or a different host when either
# side is an IP address); a redirect within the same registrable domain keeps its finding reported.
HTTPS_TO_HTTP_REDIRECT_TEMPLATE_ID = "https-to-http-redirect"
META_REFRESH_HTTP_URL_RE = re.compile(
    r"""<meta[^>]*http-equiv=["']?refresh["']?[^>]*content=["'][^"']*url=(?P<url>http://[^"'\s>]+)""",
    re.IGNORECASE,
)


# The upstream fingerprinthub-web-fingerprints template runs a large set of case-insensitive
# word matchers over the response body to fingerprint web technologies. On an opaque binary
# payload (e.g. a 2.4 MB `application/octet-stream` data file), short markers such as `zoho`
# match by chance inside the encoded bytes, reporting a technology that is not present. Such a
# finding is a false positive and is suppressed when the response declares a non-textual binary
# Content-Type; a response rendered as web content keeps its finding reported.
FINGERPRINTHUB_WEB_FINGERPRINTS_TEMPLATE_ID = "fingerprinthub-web-fingerprints"
# Known textual application media types and opaque binary media-type prefixes for the
# binary-payload guard; unclassified media types default to reported to stay conservative.
TEXTUAL_APPLICATION_CONTENT_TYPES = frozenset(
    {
        "application/json",
        "application/xml",
        "application/javascript",
        "application/x-javascript",
        "application/ecmascript",
        "application/xhtml+xml",
    }
)
NON_TEXTUAL_CONTENT_TYPE_PREFIXES = (
    "image/",
    "video/",
    "audio/",
    "font/",
    "binary/",
    "application/vnd.openxmlformats-officedocument.",
    "application/vnd.oasis.opendocument.",
    "application/vnd.ms-",
    "application/font-",
    "application/x-font-",
)
OPAQUE_BINARY_CONTENT_TYPES = frozenset(
    {
        "application/octet-stream",
        "application/pdf",
        "application/gzip",
        "application/zip",
        "application/x-tar",
        "application/x-gzip",
        "application/x-bzip",
        "application/x-bzip2",
        "application/x-7z-compressed",
        "application/x-rar-compressed",
        "application/x-xz",
        "application/x-compress",
        "application/zstd",
        "application/protobuf",
        "application/x-msdownload",
        "application/java-archive",
        "application/vnd.android.package-archive",
        "application/wasm",
    }
)

# Cookie names set by edge infrastructure rather than by the scanned application: Cloudflare bot
# management, Google Cloud Load Balancer affinity and anti-abuse cookies, AWS ELB/ALB sticky
# cookies, Akamai bot-manager cookies and load-balancer persistence/routing cookies (SERVERID).
# A missing SameSite/Secure/HttpOnly attribute on them is not a weakness of the scanned application.
INFRASTRUCTURE_COOKIE_NAMES = {
    "__cf_bm",
    "__cfduid",
    "__cflb",
    "__cfruid",
    "_cfuvid",
    "cf_clearance",
    "gclb",
    "google_abuse_exemption",
    "awsalb",
    "awsalbtg",
    "awselb",
    "awselbcors",
    "serverid",
    "ak_bmsc",
    "bm_sz",
    "_abck",
}


def _is_known_false_positive(nuclei_data_dict: dict[str, Any]) -> bool:
    """Tell whether a nuclei result matches a known false-positive template.

    Args:
        nuclei_data_dict: A single parsed nuclei JSON event.

    Returns:
        True when the template-id is suppressed as a whole or the
        (template-id, matcher-name) pair is a known false positive.
    """
    template_id = nuclei_data_dict.get("template-id")
    matcher_name = nuclei_data_dict.get("matcher-name")
    return (
        template_id in KNOWN_FP_TEMPLATE_IDS
        or (template_id, matcher_name) in KNOWN_FP_MATCHERS
    )


def _extract_set_cookie_values(response: str) -> list[str]:
    """Extract the Set-Cookie header values of a raw HTTP response.

    Args:
        response: The raw HTTP response captured by nuclei.

    Returns:
        The values of the `Set-Cookie` headers, in order of appearance.
    """
    values = []
    for line in response.splitlines():
        if line == "":
            break
        if line.lower().startswith("set-cookie:"):
            values.append(line.split(":", 1)[1].strip())
    return values


def _is_deletion_directive(set_cookie: str) -> bool:
    """Tell whether a Set-Cookie value is an expired cookie-deletion directive.

    A non-positive Max-Age or an epoch Expires date drops the cookie. An empty
    value or the literal `deleted` does not, by itself, expire a cookie.
    Max-Age takes precedence over Expires, including when it keeps a cookie alive.

    Args:
        set_cookie: One `Set-Cookie` header value.

    Returns:
        True when the cookie is a deletion directive.
    """
    attributes = {}
    for attribute in set_cookie.split(";")[1:]:
        name, separator, value = attribute.partition("=")
        if separator == "=":
            name = name.strip().lower()
            value = value.strip()
            if name == "max-age" and re.fullmatch(r"-?[0-9]+", value) is None:
                continue
            attributes[name] = value
    max_age = attributes.get("max-age")
    if max_age is not None and re.fullmatch(r"-?[0-9]+", max_age) is not None:
        return max_age.startswith("-") or max_age.strip("0") == ""
    expires = attributes.get("expires")
    if expires is None:
        return False
    try:
        # Restrict this proof to explicit epoch expiry. Comparing an archived
        # response's cookies with today's time would suppress formerly live ones.
        return email.utils.parsedate_to_datetime(expires).year == 1970
    except (ValueError, TypeError, OverflowError):
        return False


def _is_infrastructure_cookie(set_cookie: str) -> bool:
    """Tell whether a Set-Cookie value belongs to edge infrastructure.

    Args:
        set_cookie: One `Set-Cookie` header value.

    Returns:
        True when the cookie name is a known infrastructure/bot-management cookie.
    """
    name = set_cookie.split("=", 1)[0].strip().lower()
    return name in INFRASTRUCTURE_COOKIE_NAMES


def _extracted_cookie_values(nuclei_data_dict: dict[str, Any]) -> list[str]:
    """Return the extracted cookie values reported by a flow/javascript template.

    The flow/javascript versions of `cookies-without-secure` and
    `cookies-without-httponly` report the cookie names in `extracted-results` and put the script
    output in `response`, so the raw Set-Cookie headers are not part of the event.

    Args:
        nuclei_data_dict: A single parsed nuclei JSON event.

    Returns:
        The non-empty string values of `extracted-results`.
    """
    extracted_results = nuclei_data_dict.get("extracted-results")
    if not isinstance(extracted_results, list) or len(extracted_results) == 0:
        return []
    values = []
    for extracted_result in extracted_results:
        if not isinstance(extracted_result, str) or extracted_result == "":
            return []
        values.append(extracted_result)
    return values


def _is_cookie_attribute_false_positive(nuclei_data_dict: dict[str, Any]) -> bool:
    """Tell whether a cookie-attribute finding only concerns infrastructure or
    expired cookies rather than application session cookies.

    The upstream cookie-attribute templates fire on any Set-Cookie lacking the attribute, so a
    response that only sets infrastructure cookies or expired cookie-deletion directives is
    reported as an application cookie gap. Such a finding is a false positive and is suppressed
    only when every reported cookie is a deletion directive or an infrastructure cookie; any
    application cookie keeps the finding reported. Flow/javascript templates report cookie names
    in `extracted-results` instead of the raw Set-Cookie headers, so those are inspected when the
    response carries no Set-Cookie header.

    Args:
        nuclei_data_dict: A single parsed nuclei JSON event.

    Returns:
        True when the finding is a known cookie-attribute false positive.
    """
    if nuclei_data_dict.get("template-id") not in COOKIE_ATTRIBUTE_TEMPLATE_IDS:
        return False
    response = nuclei_data_dict.get("response")
    if not isinstance(response, str) or response == "":
        return False
    set_cookies = _extract_set_cookie_values(response)
    if len(set_cookies) == 0:
        set_cookies = _extracted_cookie_values(nuclei_data_dict)
    if len(set_cookies) == 0:
        return False
    return all(
        _is_deletion_directive(set_cookie) or _is_infrastructure_cookie(set_cookie)
        for set_cookie in set_cookies
    )


def _extract_csp_sources(response: str, directive_name: str) -> list[str]:
    """Collect enforced CSP sources for the directive and its subdirectives.

    The upstream matcher looks for the directive name as a prefix, so the
    script-src matcher can also fire on script-src-elem or script-src-attr.
    """
    sources: list[str] = []
    for line in response.splitlines():
        if line == "":
            break
        header_name, separator, header_value = line.partition(":")
        if separator != ":" or header_name.strip().lower() != "content-security-policy":
            continue
        for directive in header_value.split(";"):
            parts = directive.split()
            if len(parts) == 0:
                continue
            name = parts[0].lower()
            if name == directive_name or name.startswith(f"{directive_name}-"):
                sources.extend(parts[1:])
    return sources


def _csp_source_host(source: str) -> str:
    """Extract the host part of one CSP source.

    Args:
        source: One whitespace-separated CSP source.

    Returns:
        The lowercased host, with any scheme, path and port stripped.
    """
    _, _, authority = source.strip().lower().rpartition("://")
    host = authority.partition("/")[0]
    if host.startswith("["):
        closing_bracket = host.find("]")
        if closing_bracket != -1:
            return host[: closing_bracket + 1]
    return host.partition(":")[0]


def _csp_directive_source_is_unsafe(source: str) -> bool:
    """Tell whether one CSP source is genuinely unsafe under the weak-csp-detect matchers.

    A wildcard host allows every hostname, even with a scheme or port
    restriction. Subdomain wildcards and port-only wildcards keep the hostname
    restricted.

    Args:
        source: One whitespace-separated CSP source.

    Returns:
        True when the source is genuinely unsafe, False otherwise.
    """
    source = source.strip().lower()
    return _csp_source_host(source) == "*" or source.startswith(
        ("'unsafe-", "data:", "blob:")
    )


def _is_csp_script_src_subdomain_wildcard_fp(nuclei_data_dict: dict[str, Any]) -> bool:
    """Tell whether a csp-script-src-wildcard finding only flags scoped wildcards.

    The template reports any `*` inside the `script-src` directive, including subdomain-scoped
    wildcards (`*.arkoselabs.com`) and port wildcards (`127.0.0.1:*`), which do not allow
    scripts from any origin. A directive with no any-origin host wildcard is a false positive;
    a bare `*` or `https://*` source keeps the finding reported.

    Args:
        nuclei_data_dict: A single parsed nuclei JSON event.

    Returns:
        True when the finding is a known csp-script-src-wildcard false positive.
    """
    if nuclei_data_dict.get("template-id") != CSP_SCRIPT_SRC_WILDCARD_TEMPLATE_ID:
        return False
    response = nuclei_data_dict.get("response")
    if not isinstance(response, str) or response == "":
        return False
    sources = _extract_csp_sources(response, "script-src")
    if len(sources) == 0:
        return False
    return not any(_csp_source_host(source) == "*" for source in sources)


def _is_csp_report_only_redirect_fp(nuclei_data_dict: dict[str, Any]) -> bool:
    """Tell whether a csp-report-only-only finding matched a redirect response.

    The upstream csp-report-only-only template flags any response carrying a
    Content-Security-Policy-Report-Only header without an enforcing Content-Security-Policy
    header. A redirect response has no document content to protect and the policy is not
    applied to the followed resource, so the absence of an enforcing policy on the redirect
    does not show missing XSS mitigation. Only a redirect status response with a Location
    header is suppressed; a content response keeps its finding reported.

    Args:
        nuclei_data_dict: A single parsed nuclei JSON event.

    Returns:
        True when the finding is a csp-report-only-only false positive on a redirect response.
    """
    if nuclei_data_dict.get("template-id") != CSP_REPORT_ONLY_ONLY_TEMPLATE_ID:
        return False
    response = nuclei_data_dict.get("response")
    if not isinstance(response, str) or response == "":
        return False
    status_code = _extract_status_code(response)
    if status_code not in HTTP_REDIRECT_STATUS_CODES:
        return False
    location = _extract_header_value(response, "location")
    return location is not None and location != ""


def _is_cloudflare_challenge_response(response: str) -> bool:
    """Tell whether a raw HTTP response is a Cloudflare challenge/error page.

    Cloudflare serves its bot challenge from its shared edge with a `Server: cloudflare` header;
    the page is Cloudflare infrastructure rather than the scanned application. The `Cf-Mitigated`
    challenge header identifies it on an error response, and a 403 body carrying a known
    Cloudflare challenge interstitial (such as the `Redirecting to #<id>` stub) identifies older
    challenge responses. A successful response keeps its finding reported.

    Args:
        response: The raw HTTP response captured by nuclei.

    Returns:
        True when the response is a Cloudflare challenge page.
    """
    server = _extract_header_value(response, "server")
    if server is None or server.lower() != CLOUDFLARE_SERVER_HEADER_VALUE:
        return False
    status_code = _extract_status_code(response)
    if status_code is None or status_code < 400:
        return False
    mitigated = _extract_header_value(response, CLOUDFLARE_MITIGATED_HEADER)
    if mitigated is not None and "challenge" in mitigated.lower():
        return True
    if status_code != 403:
        return False
    _, separator, body = response.partition("\r\n\r\n")
    if separator == "":
        return False
    if CLOUDFLARE_CHALLENGE_BODY_RE.search(body) is not None:
        return True
    lowered_body = body.lower()
    return any(marker in lowered_body for marker in CLOUDFLARE_CHALLENGE_BODY_MARKERS)


def _is_weak_csp_cloudflare_challenge_fp(
    nuclei_data_dict: dict[str, Any],
) -> bool:
    """Tell whether a weak-csp-detect finding was read from a Cloudflare challenge page.

    The upstream weak-csp-detect template evaluates the CSP header of the first response it gets.
    When a host sits behind Cloudflare's bot challenge, the response is Cloudflare's own 403
    challenge page whose CSP policy is shared edge infrastructure, not the application's policy.
    Such a finding is a false positive and is suppressed only when the response is a Cloudflare
    challenge page; a weak policy on an application response keeps its finding reported.

    Args:
        nuclei_data_dict: A single parsed nuclei JSON event.

    Returns:
        True when the finding is a weak-csp-detect false positive on a Cloudflare challenge page.
    """
    if nuclei_data_dict.get("template-id") != WEAK_CSP_DETECT_TEMPLATE_ID:
        return False
    response = nuclei_data_dict.get("response")
    if not isinstance(response, str) or response == "":
        return False
    return _is_cloudflare_challenge_response(response)


def _is_weak_csp_subdomain_wildcard_fp(nuclei_data_dict: dict[str, Any]) -> bool:
    """Tell whether a weak-csp-detect finding only flags subdomain-scoped wildcards.

    The `unsafe-script-src`/`unsafe-default-src` matchers report any directive that contains
    `unsafe-inline`/`unsafe-eval`/`unsafe-hashes`, host wildcards, `data:` or `blob:`.
    A directive whose only flagged sources are subdomain-scoped wildcards (e.g. `*.arkoselabs.com`)
    carries no such unsafe keyword, so the finding is a false positive. Any genuinely unsafe source
    keeps the finding reported.

    Args:
        nuclei_data_dict: A single parsed nuclei JSON event.

    Returns:
        True when the finding is a known weak-csp-detect subdomain-wildcard false positive.
    """
    if nuclei_data_dict.get("template-id") != WEAK_CSP_DETECT_TEMPLATE_ID:
        return False
    matcher_name = nuclei_data_dict.get("matcher-name")
    if matcher_name not in WEAK_CSP_UNSAFE_MATCHERS:
        return False
    directive_name = (
        "script-src" if matcher_name == "unsafe-script-src" else "default-src"
    )
    response = nuclei_data_dict.get("response")
    if not isinstance(response, str) or response == "":
        return False
    sources = _extract_csp_sources(response, directive_name)
    if len(sources) == 0:
        return False
    return not any(_csp_directive_source_is_unsafe(source) for source in sources)


def _extract_header_value(response: str, header_name: str) -> str | None:
    """Return the value of a named header of a raw HTTP response.

    Args:
        response: The raw HTTP response captured by nuclei.
        header_name: The case-insensitive name of the header to look up.

    Returns:
        The header's value, or None when the response carries no such header.
    """
    for line in response.splitlines():
        if line == "":
            break
        name, separator, value = line.partition(":")
        if separator != ":" or name.strip().lower() != header_name:
            continue
        return value.strip()
    return None


def _normalized_content_type(response: str) -> str | None:
    """Return the normalized media type of a raw HTTP response.

    Args:
        response: The raw HTTP response captured by nuclei.

    Returns:
        The lowercased media type without parameters, or None when the response
        carries no Content-Type header.
    """
    content_type = _extract_header_value(response, "content-type")
    if content_type is None:
        return None
    return content_type.lower().split(";", 1)[0].strip()


def _is_opaque_binary_content_type(content_type: str) -> bool:
    """Tell whether a normalized media type is a non-textual binary payload.

    Known textual types (text/*, JSON/XML/Javascript application types and
    +json/+xml suffixes, plus the actively rendered image/svg+xml) are kept
    reportable; unrecognized types also default to reportable to stay
    conservative.

    Args:
        content_type: A normalized, lowercased media type without parameters.

    Returns:
        True when the media type is a known opaque binary type.
    """
    if content_type == "image/svg+xml":
        return False
    if content_type.startswith("text/"):
        return False
    if content_type in TEXTUAL_APPLICATION_CONTENT_TYPES:
        return False
    if content_type.endswith(("+json", "+xml")):
        return False
    return content_type in OPAQUE_BINARY_CONTENT_TYPES or content_type.startswith(
        NON_TEXTUAL_CONTENT_TYPE_PREFIXES
    )


def _is_missing_sri_aws_waf_interstitial_fp(nuclei_data_dict: dict[str, Any]) -> bool:
    """Tell whether a missing-SRI finding fired on an AWS WAF CAPTCHA/challenge interstitial.

    The upstream `missing-sri` template reports any HTML response that loads an external script or
    stylesheet without SRI. When the scanned host sits behind AWS WAF, the WAF serves its own
    challenge page (marked by the `X-Amzn-Waf-Action` header) in place of the application page, and
    the flagged scripts are AWS-owned anti-bot scripts rather than the application's assets. Such a
    finding is a false positive and is suppressed only when the response carries the AWS WAF action
    header with an interstitial value; a genuine application page missing SRI keeps its finding.

    Args:
        nuclei_data_dict: A single parsed nuclei JSON event.

    Returns:
        True when the finding is an AWS WAF interstitial missing-SRI false positive.
    """
    if nuclei_data_dict.get("template-id") != MISSING_SRI_TEMPLATE_ID:
        return False
    response = nuclei_data_dict.get("response")
    if not isinstance(response, str) or response == "":
        return False
    action = _extract_header_value(response, AWS_WAF_ACTION_HEADER)
    return action is not None and action.lower() in AWS_WAF_INTERSTITIAL_ACTIONS


def _is_bare_ip_target(matched_at: str) -> bool:
    """Tell whether the host of a matched target is a bare IP address.

    Args:
        matched_at: The `matched-at` value of a nuclei finding, e.g. `74.125.29.101:443`,
            `example.com:443` or `[2001:db8::1]:443`.

    Returns:
        True when the host is an IP address rather than a domain name.
    """
    target = matched_at.split("://", 1)[-1]
    if target.startswith("["):
        candidates = [target.split("]", 1)[0][1:]]
    else:
        # The whole target covers a bare address (e.g. `2001:db8::1`); the port-stripped part
        # covers an IPv4 or unbracketed IPv6 address followed by a port (e.g. `74.125.29.101:443`).
        candidates = [target, target.rsplit(":", 1)[0]]
    for candidate in candidates:
        try:
            ipaddress.ip_address(candidate)
            return True
        except ValueError:
            continue
    return False


def _is_self_signed_ssl_bare_ip_fp(nuclei_data_dict: dict[str, Any]) -> bool:
    """Tell whether a self-signed SSL finding is a bare-IP no-SNI fallback certificate.

    A bare-IP TLS handshake carries no hostname to use as SNI, so the server presents its default
    fallback certificate. Large CDN/frontend IPs answer such a handshake with a self-signed
    certificate, which makes the self-signed-ssl template report an artifact of IP scanning rather
    than the scanned service's real, CA-issued certificate. Such a certificate is not a signal
    about the scanned asset, so the finding is suppressed. Domain targets keep genuine self-signed
    certificates reported.

    Args:
        nuclei_data_dict: A single parsed nuclei JSON event.

    Returns:
        True when the finding is a self-signed SSL false positive on a bare-IP target.
    """
    if nuclei_data_dict.get("template-id") != SELF_SIGNED_SSL_TEMPLATE_ID:
        return False
    matched_at = nuclei_data_dict.get("matched-at")
    if not isinstance(matched_at, str) or matched_at == "":
        return False
    return _is_bare_ip_target(matched_at)


def _is_s3_detect_false_positive(nuclei_data_dict: dict[str, Any]) -> bool:
    """Tell whether an s3-detect finding matched a non-S3 AWS error page.

    The upstream s3-detect template's body regex matches `InvalidURI`, `InvalidArgument` and
    `NoSuchBucket`, generic AWS error codes that other services (e.g. CloudFront) also return. A
    response that only matches that regex and carries none of the S3 header markers
    (`Server: AmazonS3`, `x-amz-request-id`, `x-amz-id-2`) is not an S3 bucket, so the
    "Detect Amazon-S3 Bucket" finding is a false positive and is suppressed. A response with any
    S3 marker keeps the finding reported.

    Args:
        nuclei_data_dict: A single parsed nuclei JSON event.

    Returns:
        True when the finding is an s3-detect false positive on a non-S3 error page.
    """
    if nuclei_data_dict.get("template-id") != S3_DETECT_TEMPLATE_ID:
        return False
    response = nuclei_data_dict.get("response")
    if not isinstance(response, str) or response == "":
        return False
    header_block = response.split("\r\n\r\n", 1)[0].lower()
    # Mirror the template's own S3-confirming dsl matcher: an S3 response always carries one of
    # these markers. `x-amz-cf-id` (CloudFront) does not contain `x-amz-id`, so it is not matched.
    has_s3_marker = (
        "amazons3" in header_block
        or "x-amz-request-id" in header_block
        or "x-amz-id-2" in header_block
    )
    return not has_s3_marker


def _extracted_token_value(extracted: str) -> str | None:
    """Return the value part of an extracted `key:value` / `key=value` token match.

    Args:
        extracted: An entry of the `extracted-results` list, e.g. `key":"nuds_flags_morocco"`.

    Returns:
        The text after the first `:` or `=` separator, with surrounding quotes stripped,
        or None when no separator is present.
    """
    separator_index = len(extracted)
    for separator in (":", "="):
        index = extracted.find(separator)
        if index != -1:
            separator_index = min(separator_index, index)
    if separator_index == len(extracted):
        return None
    return extracted[separator_index + 1 :].strip("'\" \t\r\n") or None


def _is_generic_tokens_false_positive(nuclei_data_dict: dict[str, Any]) -> bool:
    """Suppress only known flag-resource identifiers, preserving credential-like values.

    Every extraction must parse and match the known resource namespace. Unknown
    identifiers and known credential prefixes remain reportable regardless of case.

    Args:
        nuclei_data_dict: A single parsed nuclei JSON event.

    Returns:
        True only when every extracted value is a known flag-resource identifier.
    """
    if nuclei_data_dict.get("template-id") != GENERIC_TOKENS_TEMPLATE_ID:
        return False
    extracted_results = nuclei_data_dict.get("extracted-results")
    if not isinstance(extracted_results, list) or len(extracted_results) == 0:
        return False
    for result in extracted_results:
        if not isinstance(result, str):
            return False
        value = _extracted_token_value(result)
        if value is None or value.lower().startswith(KNOWN_CREDENTIAL_PREFIXES):
            return False
        if BENIGN_FLAG_RESOURCE_RE.fullmatch(value) is None:
            return False
    return True


def _extract_status_code(response: str) -> int | None:
    """Extract the HTTP status code from a raw HTTP response status line.

    Args:
        response: The raw HTTP response captured by nuclei, whose first line is the status
            line, e.g. `HTTP/1.1 429 Too Many Requests`.

    Returns:
        The status code, or None when no status line can be parsed.
    """
    for line in response.splitlines():
        if line == "":
            continue
        match = re.match(r"HTTP/\d(?:\.\d+)?\s+(\d{3})", line)
        return int(match.group(1)) if match is not None else None
    return None


def _graphql_field_suggestions(response: str) -> list[str]:
    """Extract the suggested name of each `Did you mean` in a GraphQL error response.

    The error body is JSON, so the suggestion text is wrapped in escaped quotes
    (`\"`). GraphQL suggests either a field/type/argument/operation name (a bare
    identifier, possibly several separated by commas) or a selection-set syntax
    hint (`<field> { ... }`).

    Args:
        response: The raw HTTP response captured by nuclei.

    Returns:
        The first suggested text of each `Did you mean` occurrence, in order.
    """
    return re.findall(r'Did you mean \\?"([^"]*)\\"?', response)


def _is_graphql_field_suggestion_syntax_hint_fp(
    nuclei_data_dict: dict[str, Any],
) -> bool:
    """Tell whether a graphql-field-suggestion finding matched a selection-set syntax hint.

    The upstream template fires on any error body containing `Did you mean`. The
    selection-set validation error (`Field "x" of type "Y" must have a selection
    of subfields. Did you mean "x { ... }"?`) also contains `Did you mean`, but
    its suggestion is a syntax hint whose name is followed by a selection set
    (`{`), not a schema field name, so no field-suggestion disclosure occurred.
    The finding is a false positive and is suppressed only when every `Did you
    mean` suggestion in the response is a selection-set syntax hint; a suggestion
    of an actual field/type/argument/operation name (a bare identifier, e.g.
    `Did you mean "directives"?`) keeps the finding reported.

    Args:
        nuclei_data_dict: A single parsed nuclei JSON event.

    Returns:
        True when the finding is a graphql-field-suggestion false positive whose
        only `Did you mean` suggestions are selection-set syntax hints.
    """
    if nuclei_data_dict.get("template-id") != GRAPHQL_FIELD_SUGGESTION_TEMPLATE_ID:
        return False
    response = nuclei_data_dict.get("response")
    if not isinstance(response, str) or response == "":
        return False
    suggestions = _graphql_field_suggestions(response)
    if len(suggestions) == 0:
        return False
    return all("{" in suggestion for suggestion in suggestions)


def _is_google_api_key_request_url_param_fp(
    nuclei_data_dict: dict[str, Any],
) -> bool:
    """Tell whether a google-api-key finding is a public client key sent as a request URL param.

    The upstream google-api-key template is an extractor-only template: its regex
    `AIza[0-9A-Za-z\\-_]{35}` extracts any Google API key format string from the response
    body. Google API keys are public client identifiers that a client application ships
    with and sends to Google's own APIs as a `key=` query parameter; when a dynamic scan
    forwards the app's request URL (key included) to nuclei, Google's error page echoes
    the requested URL, key included, back into the response body, which the extractor
    then matches. Such a finding is a false positive and is suppressed only when every
    extracted key is the value of a `key=` query parameter of the request URL itself (as
    seen in the url/matched-at/curl-command/request fields); a key that appears in a
    response body without being a request `key=` parameter (e.g. a server-side key
    exposed in a config dump) keeps the finding reported.

    Args:
        nuclei_data_dict: A single parsed nuclei JSON event.

    Returns:
        True when every extracted Google API key is a `key=` query parameter of the request URL.
    """
    if nuclei_data_dict.get("template-id") != GOOGLE_API_KEY_TEMPLATE_ID:
        return False
    extracted_results = nuclei_data_dict.get("extracted-results")
    if not isinstance(extracted_results, list) or len(extracted_results) == 0:
        return False
    url_text = " ".join(
        str(nuclei_data_dict.get(field) or "")
        for field in ("url", "matched-at", "curl-command", "request")
    )
    if url_text == "":
        return False
    url_key_params = set(re.findall(r"[?&]key=([^&#\s\"']+)", url_text))
    if len(url_key_params) == 0:
        return False
    return all(
        isinstance(result, str) and result in url_key_params
        for result in extracted_results
    )


def _is_langfuse_panel_health_json_fp(nuclei_data_dict: dict[str, Any]) -> bool:
    """Tell whether a langfuse-panel finding matched a generic JSON health check.

    The upstream langfuse-panel template detects a Langfuse panel from any of: a
    `<title>langfuse` body, an `x-langfuse-` response header, or a 200 application/json
    response whose body contains both `"status":"OK"` and `"version"`. That third
    signature is a generic service health check used by countless non-Langfuse services
    (e.g. a Lokalise OTA health document), so a response carrying it without a genuine
    Langfuse marker does not support the detected-panel claim and the finding is a false
    positive. The response is suppressed only when the health-check signature is present
    and none of the genuine Langfuse markers is; a response with a `<title>langfuse` body
    or an `x-langfuse-` header keeps its finding reported.

    Args:
        nuclei_data_dict: A single parsed nuclei JSON event.

    Returns:
        True when the finding is a langfuse-panel false positive on a generic JSON health
        check.
    """
    if nuclei_data_dict.get("template-id") != LANGFUSE_PANEL_TEMPLATE_ID:
        return False
    response = nuclei_data_dict.get("response")
    if not isinstance(response, str) or response == "":
        return False
    header_block, separator, body = response.partition("\r\n\r\n")
    if separator == "":
        body = ""
    if "<title>langfuse" in body.lower():
        return False
    if "x-langfuse-" in header_block.lower():
        return False
    return (
        '"status":"OK"' in body
        and '"version"' in body
        and "application/json" in header_block.lower()
    )


def _is_http_missing_security_headers_error_fp(
    nuclei_data_dict: dict[str, Any],
) -> bool:
    """Tell whether a missing-security-header finding matched an error response.

    The upstream http-missing-security-headers template reports the absence of a security header
    (e.g. content-security-policy) whenever the header is absent, whatever the HTTP status. An
    error/rate-limit page (4xx/5xx, e.g. 429) is served by the edge/CDN rather than by the
    application, so a missing header on it does not reflect the application's header posture and
    the finding is a false positive. Only an error response is suppressed; a successful (2xx)
    application page keeps its finding.

    Args:
        nuclei_data_dict: A single parsed nuclei JSON event.

    Returns:
        True when the finding is an http-missing-security-headers false positive on an error page.
    """
    if nuclei_data_dict.get("template-id") != HTTP_MISSING_SECURITY_HEADERS_TEMPLATE_ID:
        return False
    response = nuclei_data_dict.get("response")
    if not isinstance(response, str) or response == "":
        return False
    status_code = _extract_status_code(response)
    if status_code is None:
        return False
    return status_code >= 400


def _is_http_missing_security_headers_hsts_plaintext_fp(
    nuclei_data_dict: dict[str, Any],
) -> bool:
    """Tell whether a missing-HSTS finding fired on a plaintext HTTP response.

    The upstream http-missing-security-headers template reports the absence of the
    Strict-Transport-Security (HSTS) header on plaintext HTTP responses too. Browsers ignore HSTS on
    non-TLS responses, so an HSTS header over http:// is never honored and requiring one there is
    meaningless; the finding is a false positive. The suppression is scoped to the
    strict-transport-security matcher on a plaintext HTTP scheme; an https:// response missing HSTS
    keeps its finding reported.

    Args:
        nuclei_data_dict: A single parsed nuclei JSON event.

    Returns:
        True when the finding is an http-missing-security-headers false positive on a plaintext
        HTTP response.
    """
    if nuclei_data_dict.get("template-id") != HTTP_MISSING_SECURITY_HEADERS_TEMPLATE_ID:
        return False
    if nuclei_data_dict.get("matcher-name") != STRICT_TRANSPORT_SECURITY_MATCHER:
        return False
    return nuclei_data_dict.get("scheme") == "http"


def _is_http_missing_security_headers_static_media_fp(
    nuclei_data_dict: dict[str, Any],
) -> bool:
    """Tell whether a missing-security-header finding matched a static media response.

    The upstream http-missing-security-headers template reports the absence of each security
    header whatever the response Content-Type. A static media response (e.g. an image/jpeg
    served from a CDN) is never rendered as a document: the document-level controls the template
    checks (cross-origin-embedder-policy, ...) have no effect on it, so their absence there does
    not reflect the application's header posture and the finding is a false positive. The
    suppression is scoped to static media Content-Types and excludes the
    strict-transport-security matcher, which is a host-level policy a browser applies to the
    host regardless of response content type (and which the plaintext-HSTS guard already
    narrows to http). A non-media response (e.g. text/html) keeps its finding.

    Args:
        nuclei_data_dict: A single parsed nuclei JSON event.

    Returns:
        True when the finding is an http-missing-security-headers false positive on a static
        media response.
    """
    if nuclei_data_dict.get("template-id") != HTTP_MISSING_SECURITY_HEADERS_TEMPLATE_ID:
        return False
    if nuclei_data_dict.get("matcher-name") == STRICT_TRANSPORT_SECURITY_MATCHER:
        return False
    response = nuclei_data_dict.get("response")
    if not isinstance(response, str) or response == "":
        return False
    normalized_content_type = _normalized_content_type(response)
    if normalized_content_type is None:
        return False
    # SVG is the one media type that is rendered as an active XML document when a
    # browser navigates to it directly, so document-level controls still apply and
    # its missing headers remain a genuine finding.
    if normalized_content_type == "image/svg+xml":
        return False
    return normalized_content_type.startswith(STATIC_MEDIA_CONTENT_TYPE_PREFIXES)


def _is_http_missing_security_headers_json_fp(
    nuclei_data_dict: dict[str, Any],
) -> bool:
    """Tell whether a missing-security-header finding matched a JSON data response.

    The upstream http-missing-security-headers template reports the absence of each security
    header whatever the response Content-Type. A JSON data response (e.g. an application/json OTA
    bundle served from a CDN) is never rendered as a document: the document-level controls the
    template checks (cross-origin-embedder-policy, ...) have no effect on it, so their absence
    there does not reflect the application's header posture and the finding is a false positive.
    The suppression is scoped to JSON Content-Types and to the template's document-level matchers;
    resource-level matchers (x-content-type-options, cross-origin-resource-policy) and the
    host-level strict-transport-security matcher keep their findings reported. A non-JSON response
    (e.g. text/html) keeps its finding.

    Args:
        nuclei_data_dict: A single parsed nuclei JSON event.

    Returns:
        True when the finding is an http-missing-security-headers false positive on a JSON data
        response.
    """
    if nuclei_data_dict.get("template-id") != HTTP_MISSING_SECURITY_HEADERS_TEMPLATE_ID:
        return False
    if (
        nuclei_data_dict.get("matcher-name")
        not in DOCUMENT_LEVEL_SECURITY_HEADER_MATCHERS
    ):
        return False
    response = nuclei_data_dict.get("response")
    if not isinstance(response, str) or response == "":
        return False
    return _normalized_content_type(response) == JSON_CONTENT_TYPE


def _extract_sts_header_values(response: str) -> list[str]:
    """Extract the Strict-Transport-Security header values of a raw HTTP response.

    Args:
        response: The raw HTTP response captured by nuclei.

    Returns:
        The values of the `Strict-Transport-Security` headers, in order of appearance.
    """
    values = []
    for line in response.splitlines():
        if line == "":
            break
        if line.lower().startswith("strict-transport-security:"):
            values.append(line.split(":", 1)[1].strip())
    return values


def _sts_max_age(header_value: str) -> int | None:
    """Return the max-age attribute of one Strict-Transport-Security header value.

    Args:
        header_value: One `Strict-Transport-Security` header value.

    Returns:
        The max-age in seconds, or None when the header carries no parseable max-age.
    """
    match = re.search(r"(?i)\bmax-age\s*=\s*([0-9]+)", header_value)
    if match is None:
        return None
    return int(match.group(1))


def _is_weak_hsts_compliant_first_header_fp(
    nuclei_data_dict: dict[str, Any],
) -> bool:
    """Tell whether a weak-HSTS finding fires on a response whose effective STS policy is compliant.

    The upstream weak-hsts-detect matcher reports any `Strict-Transport-Security` header with a
    max-age below one year, even when that weaker header is a later duplicate. Per RFC 6797 a user
    agent processes only the first Strict-Transport-Security header field, so when the first
    header's max-age is one year or more the response's effective policy is compliant and the
    finding is a false positive. A response whose first header is genuinely weak keeps its finding
    reported.

    Args:
        nuclei_data_dict: A single parsed nuclei JSON event.

    Returns:
        True when the finding is a weak-HSTS false positive on a compliant first header.
    """
    if nuclei_data_dict.get("template-id") != WEAK_HSTS_DETECT_TEMPLATE_ID:
        return False
    response = nuclei_data_dict.get("response")
    if not isinstance(response, str) or response == "":
        return False
    header_values = _extract_sts_header_values(response)
    if len(header_values) == 0:
        return False
    first_max_age = _sts_max_age(header_values[0])
    if first_max_age is None:
        return False
    return first_max_age >= ONE_YEAR_SECONDS


def _is_vercel_security_checkpoint(response: str) -> bool:
    """Tell whether a raw HTTP response is a Vercel Security Checkpoint challenge page.

    Vercel's Security Checkpoint serves its bot-challenge interstitial with a `Server: Vercel`
    banner and an `X-Vercel-Mitigated: challenge` header. The page is Vercel infrastructure, not
    the scanned application.

    Args:
        response: The raw HTTP response captured by nuclei.

    Returns:
        True when the response is a Vercel Security Checkpoint challenge page.
    """
    server = _extract_header_value(response, "server")
    if server is None or server.lower() != VERCEL_SERVER_HEADER_VALUE:
        return False
    mitigated = _extract_header_value(response, VERCEL_MITIGATED_HEADER)
    return mitigated is not None and "challenge" in mitigated.lower()


def _is_tech_detect_cdn_challenge_fp(nuclei_data_dict: dict[str, Any]) -> bool:
    """Tell whether a tech-detect finding fired on a CDN/WAF challenge page.

    The upstream tech-detect template fingerprints the technology stack of the first page it
    receives. When a host sits behind Vercel's Security Checkpoint, the response is Vercel's own
    challenge interstitial (built with Astro) rather than the application's page, so any technology
    detected there is the challenge page's framework, not the target's stack. Such a finding is a
    false positive and is suppressed only when the response is a Vercel Security Checkpoint page; a
    technology detected on the application's own page keeps its finding.

    Args:
        nuclei_data_dict: A single parsed nuclei JSON event.

    Returns:
        True when the finding is a tech-detect false positive on a Vercel challenge page.
    """
    if nuclei_data_dict.get("template-id") != TECH_DETECT_TEMPLATE_ID:
        return False
    response = nuclei_data_dict.get("response")
    if not isinstance(response, str) or response == "":
        return False
    return _is_vercel_security_checkpoint(response)


def _is_jboss_verb_bypass_vercel_challenge_fp(
    nuclei_data_dict: dict[str, Any],
) -> bool:
    """Tell whether a JBoss verb-bypass finding fired on a Vercel challenge page.

    The upstream CVE-2010-0738 template reports a JBoss web-console authentication bypass from a
    differing HEAD/GET status code on /web-console/ServerInfo.jsp (HEAD=200, GET=403), assuming a
    JBoss deployment. When a host sits behind Vercel's Security Checkpoint, Vercel answers the GET
    with its own 403 bot-challenge interstitial while the HEAD passes through, so the status delta
    is the Vercel WAF's and the stored response is a Vercel challenge page rather than a JBoss
    console. Such a finding is a false positive and is suppressed only when the response is a Vercel
    Security Checkpoint page; a genuine verb-bypass response on an actual JBoss console keeps its
    finding.

    Args:
        nuclei_data_dict: A single parsed nuclei JSON event.

    Returns:
        True when the finding is a JBoss verb-bypass false positive on a Vercel challenge page.
    """
    if nuclei_data_dict.get("template-id") != JBOSS_VERB_BYPASS_TEMPLATE_ID:
        return False
    response = nuclei_data_dict.get("response")
    if not isinstance(response, str) or response == "":
        return False
    return _is_vercel_security_checkpoint(response)


def _is_microsoft_iis_version_header_false_positive(
    nuclei_data_dict: dict[str, Any],
) -> bool:
    """Tell whether an IIS version finding matched an `IIS` substring in a non-IIS response.

    The upstream microsoft-iis-version template runs a single word matcher `IIS` over the whole
    response header block and extracts the `Server` header value. Because the matcher scans every
    header value, any occurrence of `IIS` in an unrelated header (e.g. a Cloudflare `__cf_bm`
    cookie value containing `pIISg`) makes the template claim a Microsoft IIS version detection
    while the extracted `Server` header is `cloudflare`. A genuine detection has a `Server` header
    carrying an IIS marker (e.g. `Server: Microsoft-IIS/10.0`); a response whose `Server` header is
    present and carries no IIS marker does not support the claim and is suppressed. A missing
    `Server` header or a missing/unparseable response keeps its finding reported.

    Args:
        nuclei_data_dict: A single parsed nuclei JSON event.

    Returns:
        True when the finding is a microsoft-iis-version false positive on a non-IIS Server header.
    """
    if nuclei_data_dict.get("template-id") != MICROSOFT_IIS_VERSION_TEMPLATE_ID:
        return False
    response = nuclei_data_dict.get("response")
    if not isinstance(response, str) or response == "":
        return False
    server = _extract_header_value(response, "server")
    if server is None:
        return False
    return "iis" not in server.lower()


def _is_front_page_misconfig_sharepoint_fp(
    nuclei_data_dict: dict[str, Any],
) -> bool:
    """Tell whether a FrontPage misconfiguration finding matched a SharePoint platform page.

    The upstream ms-front-page-misconfig template reports FrontPage Server Extensions
    configuration files (FPVersion=, vti_extenderversion:, ...) as an exposed legacy FrontPage
    misconfiguration from old IIS servers. SharePoint Server / SharePoint Online serve the
    standard `_vti_inf.html` page by design and identify themselves with a
    `MicrosoftSharePointTeamServices` header, so such a response is a vendor-maintained platform
    page rather than a legacy IIS exposure. The finding is suppressed only when the response
    carries that SharePoint platform header; a genuine old-IIS FrontPage Server Extensions
    response keeps its finding.

    Args:
        nuclei_data_dict: A single parsed nuclei JSON event.

    Returns:
        True when the finding is a FrontPage misconfiguration false positive on a SharePoint
        response.
    """
    if nuclei_data_dict.get("template-id") != FRONT_PAGE_MISCONFIG_TEMPLATE_ID:
        return False
    response = nuclei_data_dict.get("response")
    if not isinstance(response, str) or response == "":
        return False
    return _extract_header_value(response, SHAREPOINT_PLATFORM_HEADER) is not None


def _is_xss_deprecated_header_blocking_fp(
    nuclei_data_dict: dict[str, Any],
) -> bool:
    """Tell whether an XSS-Protection finding matched the legacy blocking header value.

    The upstream xss-deprecated-header template fires on any `X-XSS-Protection` header whose
    value starts with `1`, including the legacy blocking form `1; mode=block`. Modern browsers
    ignore the deprecated header, and the blocking form does not enable the filtering-based XSS
    the template describes. The finding is suppressed only when the first `X-XSS-Protection`
    header is exactly `1; mode=block` (case- and whitespace-insensitive); a filtering value
    such as `1` or `1; mode=filter`, extra directives, a missing header or a missing/non-string
    response keeps its finding reported.

    Args:
        nuclei_data_dict: A single parsed nuclei JSON event.

    Returns:
        True when the finding is an xss-deprecated-header false positive on the blocking header.
    """
    if nuclei_data_dict.get("template-id") != XSS_DEPRECATED_HEADER_TEMPLATE_ID:
        return False
    response = nuclei_data_dict.get("response")
    if not isinstance(response, str) or response == "":
        return False
    header_value = _extract_header_value(response, X_XSS_PROTECTION_HEADER)
    if header_value is None:
        return False
    directives = ["".join(part.split()).lower() for part in header_value.split(";")]
    return directives == ["1", "mode=block"]


def _is_robots_txt_endpoint_no_endpoints_fp(
    nuclei_data_dict: dict[str, Any],
) -> bool:
    """Tell whether a robots-txt-endpoint finding extracted no endpoint.

    The upstream robots-txt-endpoint template matches any 200 text/plain robots.txt
    containing `User-agent:` and extracts endpoint paths from Allow/Disallow lines. An
    allow-all robots.txt (`User-agent: *` followed by an empty `Disallow:`) matches the
    template while yielding no endpoint, so the endpoint-prober finding discloses nothing.
    The finding is suppressed only when the template matched and no endpoint was extracted;
    a robots.txt whose Allow/Disallow lines yield at least one endpoint keeps its finding.

    Args:
        nuclei_data_dict: A single parsed nuclei JSON event.

    Returns:
        True when the finding is a robots-txt-endpoint false positive with no extracted endpoint.
    """
    if nuclei_data_dict.get("template-id") != ROBOTS_TXT_ENDPOINT_TEMPLATE_ID:
        return False
    extracted_results = nuclei_data_dict.get("extracted-results")
    if extracted_results is None:
        return True
    return isinstance(extracted_results, list) and len(extracted_results) == 0


def _is_cpanel_backup_exclude_ip_echo_fp(
    nuclei_data_dict: dict[str, Any],
) -> bool:
    """Tell whether a cPanel backup-exclusion finding matched a catch-all IP echo.

    The upstream cpanel-backup-exclude-exposure template reports any 200 response with a
    text/plain, application/octet-stream or text/x-config Content-Type and a body longer than
    10 bytes without HTML/JSON/XML/image markers as a publicly accessible cpbackup-exclude.conf.
    A catch-all endpoint such as icanhazip.com answers every path with a plain-text IP echo (its
    body is the caller's IP address), satisfying those conditions even though no cPanel
    configuration file is exposed. Such a finding is a false positive and is suppressed only when
    the response body is a single IP address; a genuine configuration file (a list of filesystem
    paths) keeps its finding reported.

    Args:
        nuclei_data_dict: A single parsed nuclei JSON event.

    Returns:
        True when the finding is a cPanel backup-exclusion false positive on an IP echo.
    """
    if nuclei_data_dict.get("template-id") != CPANEL_BACKUP_EXCLUDE_TEMPLATE_ID:
        return False
    response = nuclei_data_dict.get("response")
    if not isinstance(response, str) or response == "":
        return False
    _, separator, body = response.partition("\r\n\r\n")
    if separator == "":
        return False
    candidate = body.strip()
    if candidate == "":
        return False
    try:
        ipaddress.ip_address(candidate)
    except ValueError:
        return False
    return True


def _find_html_tag_end(html: str, tag_start: int) -> int | None:
    """Return the index just past the ``>`` closing the tag starting at ``tag_start``."""
    quote: str | None = None
    index = tag_start + 1
    while index < len(html):
        char = html[index]
        if quote is not None:
            if char == quote:
                quote = None
        elif char in "\"'":
            quote = char
        elif char == ">":
            return index + 1
        index += 1
    return None


def _find_html_raw_text_end(html: str, element: str, content_start: int) -> int | None:
    """Return the index just past a raw-text element's closing tag, if present."""
    closing_tag = _HTML_RAW_TEXT_CLOSING_TAG_RES[element].search(html, content_start)
    if closing_tag is None:
        return None
    return _find_html_tag_end(html, closing_tag.start())


def _strip_html_comments(html: str) -> str:
    """Strip HTML comments outside raw-text ``<script>``/``<style>`` elements.

    Browsers treat ``<!-- ... -->`` as a comment only in normal markup. Inside
    ``<script>`` and ``<style>`` raw-text elements the sequence is literal content,
    and legacy wrappers such as ``<script><!-- ... --></script>`` are still executed.
    Keeping raw-text elements intact ensures an active marker inside one is not
    mistaken for commented-out code. An unclosed comment is preserved as-is rather
    than discarding the rest of the document.

    Args:
        html: Response body to strip comments from.

    Returns:
        The body with HTML comments outside raw-text elements removed.
    """
    parts: list[str] = []
    index = 0
    length = len(html)
    while index < length:
        tag_start = html.find("<", index)
        if tag_start == -1:
            parts.append(html[index:])
            break
        parts.append(html[index:tag_start])
        if html.startswith("<!--", tag_start):
            comment_end = html.find("-->", tag_start + 4)
            if comment_end == -1:
                parts.append(html[tag_start:])
                break
            index = comment_end + 3
            continue
        tag_match = _HTML_TAG_NAME_RE.match(html, tag_start)
        if tag_match is None:
            parts.append("<")
            index = tag_start + 1
            continue
        is_closing_tag = tag_match.group(1) == "/"
        element = tag_match.group(2).lower()
        tag_end = _find_html_tag_end(html, tag_start)
        if tag_end is None:
            parts.append(html[tag_start:])
            break
        if not is_closing_tag and element in _HTML_RAW_TEXT_ELEMENTS:
            raw_text_end = _find_html_raw_text_end(html, element, tag_end)
            if raw_text_end is None:
                parts.append(html[tag_start:])
                break
            parts.append(html[tag_start:raw_text_end])
            index = raw_text_end
            continue
        parts.append(html[tag_start:tag_end])
        index = tag_end
    return "".join(parts)


def _is_hotjar_rum_detect_commented_out_fp(
    nuclei_data_dict: dict[str, Any],
) -> bool:
    """Tell whether a hotjar-rum-detect finding matched only commented-out code.

    The upstream hotjar-rum-detect template reports any 200 or 400 response whose body
    contains a Hotjar tracking-code marker, including markers inside HTML comments. Admin
    template pages ship commented-out example snippets that browsers do not execute, so a
    response whose only Hotjar markers are inside HTML comments is not running Hotjar RUM.
    The finding is suppressed only when the body carries a Hotjar marker and none outside an
    HTML comment; a marker present in active markup, including legacy-comment-wrapped code
    inside a ``<script>`` raw-text element, keeps its finding reported.

    Args:
        nuclei_data_dict: A single parsed nuclei JSON event.

    Returns:
        True when the finding is a hotjar-rum-detect false positive on commented-out code.
    """
    if nuclei_data_dict.get("template-id") != HOTJAR_RUM_DETECT_TEMPLATE_ID:
        return False
    response = nuclei_data_dict.get("response")
    if not isinstance(response, str) or response == "":
        return False
    _, separator, body = response.partition("\r\n\r\n")
    if separator == "":
        return False
    if not any(
        pattern.search(body) is not None for pattern in HOTJAR_RUM_BODY_PATTERNS
    ):
        return False
    uncommented_body = _strip_html_comments(body)
    return not any(
        pattern.search(uncommented_body) is not None
        for pattern in HOTJAR_RUM_BODY_PATTERNS
    )


def _is_fingerprinthub_web_fingerprints_binary_payload_fp(
    nuclei_data_dict: dict[str, Any],
) -> bool:
    """Tell whether a FingerprintHub finding matched a non-textual binary payload.

    The upstream fingerprinthub-web-fingerprints template runs a large set of case-insensitive
    word matchers over the response body to fingerprint web technologies. On an opaque binary
    payload (e.g. an `application/octet-stream` data file), short markers such as `zoho` match by
    chance inside the encoded bytes, reporting a technology that is not present. The finding is
    suppressed only when the response declares a non-textual binary Content-Type; an HTML or
    other textual web response keeps its finding reported.

    Args:
        nuclei_data_dict: A single parsed nuclei JSON event.

    Returns:
        True when the finding is a fingerprinthub-web-fingerprints false positive on a binary
        payload.
    """
    if (
        nuclei_data_dict.get("template-id")
        != FINGERPRINTHUB_WEB_FINGERPRINTS_TEMPLATE_ID
    ):
        return False
    response = nuclei_data_dict.get("response")
    if not isinstance(response, str) or response == "":
        return False
    normalized_content_type = _normalized_content_type(response)
    if normalized_content_type is None:
        return False
    return _is_opaque_binary_content_type(normalized_content_type)


def _url_hostname(url: str) -> str | None:
    """Return the normalized host of an absolute URL, or None when it has no host.

    Args:
        url: An absolute URL with a scheme, e.g. `https://example.com:443/`.

    Returns:
        The lowercased host without trailing dot (IP literals canonicalized), or None when
        absent, empty after normalization or unparseable.
    """
    candidate = url.strip()
    if "://" not in candidate:
        return None
    try:
        hostname = parse.urlsplit(candidate).hostname
    except ValueError:
        return None
    if hostname is None or hostname == "":
        return None
    host = hostname.rstrip(".").lower()
    if host == "":
        return None
    try:
        return str(ipaddress.ip_address(host))
    except ValueError:
        return host


def _http_redirect_destination(response: str) -> str | None:
    """Return the http:// destination of a Location header or a meta refresh.

    Args:
        response: The raw HTTP response captured by nuclei.

    Returns:
        The http:// redirect URL, or None when the response redirects elsewhere or carries no
        http:// destination.
    """
    location = _extract_header_value(response, "location")
    if location is not None and location.lower().startswith("http://"):
        return location
    _, separator, body = response.partition("\r\n\r\n")
    if separator == "":
        return None
    match = META_REFRESH_HTTP_URL_RE.search(body)
    if match is None:
        return None
    return match.group("url")


def _is_https_to_http_redirect_cross_site_fp(
    nuclei_data_dict: dict[str, Any],
) -> bool:
    """Tell whether a https-to-http-redirect finding redirects to a different site.

    The upstream https-to-http-redirect template matches any https:// response whose `Location`
    header or meta refresh points at an `http://` URL, without comparing hosts. A redirect to a
    different site (e.g. a bare-IP Google frontend answering with `Location:
    http://www.google.com/`) is not a downgrade of the scanned host's own service, so the finding
    is a false positive. The finding is suppressed only when the http:// redirect destination
    belongs to a different site: a different registrable domain, or a different host when either
    side is an IP address. A redirect within the same registrable domain (e.g. `example.com` to
    `www.example.com`) or a missing, unparseable response/target keeps its finding reported.

    Args:
        nuclei_data_dict: A single parsed nuclei JSON event.

    Returns:
        True when the finding is a cross-site https-to-http redirect false positive.
    """
    if nuclei_data_dict.get("template-id") != HTTPS_TO_HTTP_REDIRECT_TEMPLATE_ID:
        return False
    response = nuclei_data_dict.get("response")
    if not isinstance(response, str) or response == "":
        return False
    matched_at = nuclei_data_dict.get("matched-at")
    if not isinstance(matched_at, str) or matched_at == "":
        return False
    target_host = _url_hostname(matched_at)
    if target_host is None:
        return False
    destination = _http_redirect_destination(response)
    if destination is None:
        return False
    destination_host = _url_hostname(destination)
    if destination_host is None:
        return False
    target_domain = helpers._get_main_domain(target_host)
    destination_domain = helpers._get_main_domain(destination_host)
    if target_domain is not None and destination_domain is not None:
        return target_domain != destination_domain
    return destination_host != target_host



@dataclasses.dataclass
class Target:
    name: str
    schema: str | None = None
    port: int | None = None


@dataclasses.dataclass
class BasicCredential:
    """Credential for basic authentication passing password and login."""

    def __init__(self, login: str, password: str) -> None:
        self.login = login
        self.password = password

    @property
    def header(self) -> str:
        credentials = f"{self.login}:{self.password}"

        encoded_credentials = base64.b64encode(credentials.encode("utf-8")).decode(
            "utf-8"
        )

        auth_header = f"Authorization: Basic {encoded_credentials}"
        return auth_header


def build_basic_credential_from_message(
    message: m.Message,
) -> list[BasicCredential]:
    basic_credential = message.data.get("basic_credential")
    if basic_credential is None:
        return []
    login = basic_credential.get("login")
    if login is None:
        return []
    password = basic_credential.get("password")
    if password is None:
        return []
    return [BasicCredential(login=login, password=password)]


def build_basic_credential_from_args(
    basic_credentials: list[dict[str, str]] | None,
) -> list[BasicCredential]:
    if basic_credentials is None:
        return []
    credentials = []
    for credential in basic_credentials:
        credentials.append(
            BasicCredential(
                login=credential["login"],
                password=credential["password"],
            )
        )
    return credentials


def _summary_host(target: str) -> str | None:
    """Render only the host and explicit port, without URL credentials or query data."""
    try:
        # urlsplit interprets the first colon in a bare IPv6 literal as a port separator.
        if target.count(":") >= 2 and re.fullmatch(r"[0-9a-fA-F:.]+", target):
            return f"[{ipaddress.IPv6Address(target)}]"
        endpoint = parse.urlsplit(target if "://" in target else "//" + target)
        host = endpoint.hostname
        if host is None:
            return None
        if ":" in host:
            host = f"[{host}]"
        return host if endpoint.port is None else f"{host}:{endpoint.port}"
    except ValueError:
        return None


def _finding_summary(result: dict[str, Any]) -> str:
    """Summarize the reported match before the raw evidence."""
    template = result.get("template-id")
    if not isinstance(template, str) or template == "":
        info = result.get("info")
        template = info.get("name") if isinstance(info, dict) else None
    if not isinstance(template, str) or template == "":
        template = "Unnamed template"
    lines = [f"**Template**: `{template}`"]
    target = result.get("matched-at")
    if not isinstance(target, str) or target == "":
        target = result.get("host")
    if isinstance(target, str) and target != "":
        host = _summary_host(target)
        if host is not None and host != "":
            lines.append(f"- **Host**: `{host}`")
    protocol = result.get("type")
    if isinstance(protocol, str) and protocol != "":
        lines.append(f"- **Protocol or runner**: `{protocol}`")
    matcher = result.get("matcher-name")
    matcher_displayed = (
        result.get("matcher-status") is True
        and isinstance(matcher, str)
        and matcher != ""
    )
    if matcher_displayed:
        lines.append(f"- **Matcher**: `{matcher}`")
    response = result.get("response")
    if isinstance(response, str):
        status = re.match(r"HTTP/[0-9.]+ (\d{3})\b", response)
        if status is not None:
            lines.append(f"- **HTTP status**: {status[1]}")
    extracted = result.get("extracted-results")
    if isinstance(extracted, list) and len(extracted) > 0:
        lines.append("- **Extracted values**")
        lines.extend(
            f"  * {formatters.truncate(str(value))}"
            for value in extracted[:MAX_REPORTED_EXTRACTED_VALUES]
        )
        omitted = len(extracted) - MAX_REPORTED_EXTRACTED_VALUES
        if omitted > 0:
            lines.append(f"  * {omitted} additional values omitted from the summary.")
    elif not matcher_displayed:
        lines.append(
            "- No named matcher was confirmed and no extracted value was supplied. Review the evidence below."
        )
    return "\n".join(lines) + "\n\n"


class AgentNuclei(
    agent.Agent,
    agent_report_vulnerability_mixin.AgentReportVulnMixin,
    agent_persist_mixin.AgentPersistMixin,
):
    """Nuclei agent."""

    def __init__(
        self,
        agent_definition: agent_definitions.AgentDefinition,
        agent_settings: runtime_definitions.AgentSettings,
    ) -> None:
        agent.Agent.__init__(self, agent_definition, agent_settings)
        agent_persist_mixin.AgentPersistMixin.__init__(self, agent_settings)
        agent_report_vulnerability_mixin.AgentReportVulnMixin.__init__(self)
        self._scope_urls_regex: str | None = self.args.get("scope_urls_regex")
        self._vpn_config: str | None = self.args.get("vpn_config")
        self._dns_config: str | None = self.args.get("dns_config")
        self._basic_credentials: list[BasicCredential] = []
        self._proxy: str | None = self.args.get("proxy")
        self._template_ids: list[str] | None = self.args.get("template_ids")
        self._template_urls: list[str] | None = self.args.get("template_urls")
        self._max_host_error = int(
            self.args.get("max_host_error", DEFAULT_MAX_HOST_ERROR)
        )
        self._request_timeout = int(
            self.args.get("timeout", DEFAULT_REQUEST_TIMEOUT_SECONDS)
        )
        self._request_retries = int(self.args.get("retries", DEFAULT_REQUEST_RETRIES))
        self._templates_dir: tempfile.TemporaryDirectory[str] | None = None
        self._templates_cache: dict[str, str] = {}
        self._templates_lock = threading.Lock()
        self._skip_unreachable_targets: bool = (
            self.args.get("skip_unreachable_targets", True) is True
        )

    def start(self) -> None:
        """Enable VPN configuration at the beginning if needed."""
        wg_vpn.enable_vpn_connection(
            vpn_config=self._vpn_config, dns_config=self._dns_config
        )

    def process(self, message: m.Message) -> None:
        """Starts Nuclei scan wait for the scan to finish,
        and emit the results.

        Args:
            message: The message to process from ostorlab runtime

        Returns:

        """
        logger.debug("processing message of selector : %s", message.selector)
        if self._is_target_already_processed(message) is True:
            return

        self._mark_target_as_processed(message)
        logger.info("Preparing targets ...")
        targets = self.prepare_targets(message)
        # Filter out all the target that are out of scope.
        targets = [
            t
            for t in targets
            if self._should_process_target(self._scope_urls_regex, t) is True
        ]

        # Targets that don't answer burn the request budget on errors and retries, skip them upfront. The probe is
        # not made through a proxy, so it is only meaningful when nuclei is reaching the targets directly.
        if self._skip_unreachable_targets is True and self._proxy is None:
            reachable_targets = helpers.filter_reachable_targets(targets)
            skipped_targets = [t for t in targets if t not in reachable_targets]
            if len(skipped_targets) > 0:
                logger.warning("Skipping unreachable targets `%s`.", skipped_targets)
            targets = reachable_targets

        logger.info("Scanning targets `%s`.", targets)

        self._basic_credentials = build_basic_credential_from_message(
            message
        ) or build_basic_credential_from_args(self.args.get("basic_credentials"))
        if len(targets) > 0:
            if self._template_urls is not None:
                logger.debug("Running custom templates.")
                self._run_templates(targets)
            elif self._template_ids is not None:
                self._run_command(targets, run_default_templates=False)

            if self.args.get("use_default_templates", True):
                logger.debug("Running default templates.")
                self._run_command(targets, run_default_templates=True)
        logger.info("Done scanning targets.")

    def _parse_output(self) -> None:
        """Parse Nuclei Json output and emit the findings as vulnerabilities"""
        if path.exists(OUTPUT_PATH) is False:
            return
        with open(OUTPUT_PATH, "r", encoding="UTF-8") as f:
            lines = f.readlines()
            for line in lines:
                try:
                    nuclei_data_dict = json.loads(line)
                except json.decoder.JSONDecodeError as e:
                    logger.warning("Error while trying to decode line: %s: %s", line, e)
                    continue
                if _is_known_false_positive(nuclei_data_dict) is True:
                    logger.info(
                        "Skipping known false positive template `%s`.",
                        nuclei_data_dict.get("template-id"),
                    )
                    continue
                if _is_cookie_attribute_false_positive(nuclei_data_dict) is True:
                    logger.info(
                        "Skipping cookie attribute false positive template `%s`.",
                        nuclei_data_dict.get("template-id"),
                    )
                    continue
                if _is_csp_script_src_subdomain_wildcard_fp(nuclei_data_dict) is True:
                    logger.info(
                        "Skipping csp-script-src-wildcard subdomain wildcard false positive template `%s`.",
                        nuclei_data_dict.get("template-id"),
                    )
                    continue
                if _is_csp_report_only_redirect_fp(nuclei_data_dict) is True:
                    logger.info(
                        "Skipping csp-report-only-only false positive on redirect response `%s`.",
                        nuclei_data_dict.get("matched-at"),
                    )
                    continue
                if _is_weak_csp_subdomain_wildcard_fp(nuclei_data_dict) is True:
                    logger.info(
                        "Skipping weak-csp-detect subdomain wildcard false positive template `%s`.",
                        nuclei_data_dict.get("template-id"),
                    )
                    continue
                if _is_weak_csp_cloudflare_challenge_fp(nuclei_data_dict) is True:
                    logger.info(
                        "Skipping weak-csp-detect false positive on Cloudflare challenge page `%s`.",
                        nuclei_data_dict.get("matched-at"),
                    )
                    continue
                if _is_self_signed_ssl_bare_ip_fp(nuclei_data_dict) is True:
                    logger.info(
                        "Skipping self-signed SSL false positive on bare-IP target `%s`.",
                        nuclei_data_dict.get("matched-at"),
                    )
                    continue
                if _is_missing_sri_aws_waf_interstitial_fp(nuclei_data_dict) is True:
                    logger.info(
                        "Skipping missing-sri false positive on AWS WAF interstitial `%s`.",
                        nuclei_data_dict.get("matched-at"),
                    )
                    continue
                if _is_s3_detect_false_positive(nuclei_data_dict) is True:
                    logger.info(
                        "Skipping s3-detect false positive on non-S3 error page `%s`.",
                        nuclei_data_dict.get("matched-at"),
                    )
                    continue
                if _is_generic_tokens_false_positive(nuclei_data_dict) is True:
                    logger.info(
                        "Skipping generic-tokens false positive on benign identifier `%s`.",
                        nuclei_data_dict.get("matched-at"),
                    )
                    continue
                if _is_http_missing_security_headers_error_fp(nuclei_data_dict) is True:
                    logger.info(
                        "Skipping http-missing-security-headers false positive on error response `%s`.",
                        nuclei_data_dict.get("matched-at"),
                    )
                    continue
                if (
                    _is_http_missing_security_headers_hsts_plaintext_fp(
                        nuclei_data_dict
                    )
                    is True
                ):
                    logger.info(
                        "Skipping http-missing-security-headers false positive on plaintext HTTP `%s`.",
                        nuclei_data_dict.get("matched-at"),
                    )
                    continue
                if (
                    _is_http_missing_security_headers_static_media_fp(nuclei_data_dict)
                    is True
                ):
                    logger.info(
                        "Skipping http-missing-security-headers false positive on static media response `%s`.",
                        nuclei_data_dict.get("matched-at"),
                    )
                    continue
                if _is_http_missing_security_headers_json_fp(nuclei_data_dict) is True:
                    logger.info(
                        "Skipping http-missing-security-headers false positive on JSON data response `%s`.",
                        nuclei_data_dict.get("matched-at"),
                    )
                    continue
                if _is_weak_hsts_compliant_first_header_fp(nuclei_data_dict) is True:
                    logger.info(
                        "Skipping weak-hsts-detect false positive on compliant first header `%s`.",
                        nuclei_data_dict.get("matched-at"),
                    )
                    continue
                if _is_tech_detect_cdn_challenge_fp(nuclei_data_dict) is True:
                    logger.info(
                        "Skipping tech-detect false positive on CDN/WAF challenge page `%s`.",
                        nuclei_data_dict.get("matched-at"),
                    )
                    continue
                if _is_jboss_verb_bypass_vercel_challenge_fp(nuclei_data_dict) is True:
                    logger.info(
                        "Skipping JBoss verb-bypass false positive on Vercel challenge page `%s`.",
                        nuclei_data_dict.get("matched-at"),
                    )
                    continue
                if (
                    _is_graphql_field_suggestion_syntax_hint_fp(nuclei_data_dict)
                    is True
                ):
                    logger.info(
                        "Skipping graphql-field-suggestion false positive on selection-set syntax hint `%s`.",
                        nuclei_data_dict.get("matched-at"),
                    )
                    continue
                if _is_google_api_key_request_url_param_fp(nuclei_data_dict) is True:
                    logger.info(
                        "Skipping google-api-key false positive on public client key in request URL `%s`.",
                        nuclei_data_dict.get("matched-at"),
                    )
                    continue
                if _is_langfuse_panel_health_json_fp(nuclei_data_dict) is True:
                    logger.info(
                        "Skipping langfuse-panel false positive on generic health-check JSON `%s`.",
                        nuclei_data_dict.get("matched-at"),
                    )
                    continue
                if (
                    _is_microsoft_iis_version_header_false_positive(nuclei_data_dict)
                    is True
                ):
                    logger.info(
                        "Skipping microsoft-iis-version false positive on non-IIS Server header `%s`.",
                        nuclei_data_dict.get("matched-at"),
                    )
                    continue
                if _is_front_page_misconfig_sharepoint_fp(nuclei_data_dict) is True:
                    logger.info(
                        "Skipping ms-front-page-misconfig false positive on SharePoint response `%s`.",
                        nuclei_data_dict.get("matched-at"),
                    )
                    continue
                if _is_robots_txt_endpoint_no_endpoints_fp(nuclei_data_dict) is True:
                    logger.info(
                        "Skipping robots-txt-endpoint false positive with no extracted endpoint `%s`.",
                        nuclei_data_dict.get("matched-at"),
                    )
                    continue
                if _is_xss_deprecated_header_blocking_fp(nuclei_data_dict) is True:
                    logger.info(
                        "Skipping xss-deprecated-header false positive on legacy blocking header `%s`.",
                        nuclei_data_dict.get("matched-at"),
                    )
                    continue
                if _is_cpanel_backup_exclude_ip_echo_fp(nuclei_data_dict) is True:
                    logger.info(
                        "Skipping cpanel-backup-exclude-exposure false positive on IP echo `%s`.",
                        nuclei_data_dict.get("matched-at"),
                    )
                    continue
                if _is_hotjar_rum_detect_commented_out_fp(nuclei_data_dict) is True:
                    logger.info(
                        "Skipping hotjar-rum-detect false positive on commented-out code `%s`.",
                        nuclei_data_dict.get("matched-at"),
                    )
                    continue
                if _is_https_to_http_redirect_cross_site_fp(nuclei_data_dict) is True:
                    logger.info(
                        "Skipping https-to-http-redirect false positive on cross-site redirect `%s`.",
                        nuclei_data_dict.get("matched-at"),
                    )
                    continue
                if (
                    _is_fingerprinthub_web_fingerprints_binary_payload_fp(
                        nuclei_data_dict
                    )
                    is True
                ):
                    logger.info(
                        "Skipping fingerprinthub-web-fingerprints false positive on binary payload `%s`.",
                        nuclei_data_dict.get("matched-at"),
                    )
                    continue
                matched_at = nuclei_data_dict.get("matched-at")
                template_info = nuclei_data_dict["info"]
                evidence = formatters.report_evidence(nuclei_data_dict)
                technical_detail = _finding_summary(evidence)

                for field, title, language in (
                    ("curl-command", "Reproduction `curl` command", "bash"),
                    ("request", "Request", evidence.get("type")),
                    ("response", "Response", evidence.get("type")),
                ):
                    content = evidence.get(field)
                    if isinstance(content, str) and content != "":
                        heading = title
                        if len(content) > FINDING_MAX_SIZE:
                            heading += f" (first {FINDING_MAX_SIZE} characters)"
                        technical_detail += formatters.report_block(
                            heading, language, content[:FINDING_MAX_SIZE]
                        )

                evidence.pop("template", None)
                evidence.pop("template-id", None)
                evidence.pop("template-url", None)
                evidence.pop("request", None)
                evidence.pop("response", None)
                evidence.pop("curl-command", None)
                evidence["info"].pop("author", None)
                evidence["info"].pop("tags", None)

                extracted = evidence.get("extracted-results")
                if (
                    isinstance(extracted, list)
                    and len(extracted) > MAX_REPORTED_EXTRACTED_VALUES
                ):
                    evidence["extracted-results"] = extracted[
                        :MAX_REPORTED_EXTRACTED_VALUES
                    ]
                    evidence["extracted-results-omitted"] = (
                        len(extracted) - MAX_REPORTED_EXTRACTED_VALUES
                    )

                minified_data_dict = formatters.minify_dict(
                    evidence, formatters.truncate
                )
                scan_results = json.dumps(minified_data_dict, indent=4, sort_keys=True)
                technical_detail += formatters.report_block(
                    "Report metadata", "json", scan_results
                )

                severity = template_info.get("severity")
                vuln_location = helpers.build_result_location(
                    matched_at=matched_at,
                    host=nuclei_data_dict.get("host"),
                    result_type=nuclei_data_dict.get("type"),
                )
                dna = helpers.compute_dna(
                    vulnerability_title=template_info.get("name"),
                    vuln_location=vuln_location,
                )
                self.report_vulnerability(
                    entry=kb.Entry(
                        title=template_info.get("name"),
                        risk_rating=str(NUCLEI_RISK_MAPPING[severity].value),
                        short_description=template_info.get("description", ""),
                        description=template_info.get("description", ""),
                        recommendation=template_info.get("recommendation", ""),
                        references=self._get_references(template_info),
                        security_issue=True,
                        privacy_issue=False,
                        has_public_exploit=False,
                        targeted_by_malware=False,
                        targeted_by_ransomware=False,
                        targeted_by_nation_state=False,
                        cvss_v3_vector=template_info.get("classification", {}).get(
                            "cvss-metrics", ""
                        ),
                    ),
                    vulnerability_location=vuln_location,
                    technical_detail=technical_detail,
                    risk_rating=NUCLEI_RISK_MAPPING[severity],
                    dna=dna,
                )

    def _get_references(
        self, template_info: dict[str, dict[str, list[str]]]
    ) -> dict[str, str]:
        """Generate dict references from nuclei references template"""
        references = {}
        cwe_list = template_info.get("classification", {}).get("cwe-id", [])
        if cwe_list is not None:
            for value in cwe_list:
                link = f"""https://nvd.nist.gov/vuln/detail/{value.replace("cwe-", "")}.html"""
                references[value] = link
        cve_list = template_info.get("classification", {}).get("cve-id", [])
        if cve_list is not None:
            for value in cve_list:
                value_link = f"https://cve.mitre.org/cgi-bin/cvename.cgi?name={value}"
                references[value] = value_link
        if template_info.get("reference") is not None:
            for value in template_info["reference"]:
                references[value] = value
        return references

    def _run_templates(self, targets: list[str]) -> None:
        """Run Nuclei scan on the provided templates"""
        templates = self._get_templates()
        if len(templates) > 0:
            self._run_command(targets, templates)

    def _get_templates(self) -> list[str]:
        """Return the local paths of the custom templates, downloading each of them only once.

        The templates are the same for every target, they are fetched in parallel the first time they are needed
        and reused for the following targets. A template that failed to download is retried a few times with a
        short backoff before the scan goes on without it, so a transient error does not silently drop a template
        for the current target, and it is tried again on the next target.
        """
        if self._template_urls is None or len(self._template_urls) == 0:
            raise ValueError("No template URLs provided")

        with self._templates_lock:
            if self._templates_dir is None:
                self._templates_dir = tempfile.TemporaryDirectory()
            templates_dir = pathlib.Path(self._templates_dir.name)
            missing_urls = [
                u for u in self._template_urls if u not in self._templates_cache
            ]
            for attempt in range(TEMPLATE_DOWNLOAD_RETRIES + 1):
                if len(missing_urls) == 0:
                    break
                if attempt > 0:
                    time.sleep(TEMPLATE_DOWNLOAD_BACKOFF_SECONDS * attempt)
                self._download_templates(missing_urls, templates_dir)
                missing_urls = [
                    u for u in missing_urls if u not in self._templates_cache
                ]
            if len(missing_urls) > 0:
                logger.warning(
                    "Running without %d of %d custom templates that failed to download.",
                    len(missing_urls),
                    len(self._template_urls),
                )
            return [
                self._templates_cache[u]
                for u in self._template_urls
                if u in self._templates_cache
            ]

    def _download_templates(self, urls: list[str], templates_dir: pathlib.Path) -> None:
        """Download the templates in parallel and cache the paths of the ones that succeeded."""
        with concurrent.futures.ThreadPoolExecutor(
            max_workers=TEMPLATE_DOWNLOAD_WORKERS
        ) as executor:
            downloaded = executor.map(
                lambda u: self._download_template(u, templates_dir), urls
            )
            for url, template_path in zip(urls, downloaded):
                if template_path is not None:
                    self._templates_cache[url] = template_path

    def _download_template(self, url: str, templates_dir: pathlib.Path) -> str | None:
        """Download one template, returns its local path or None when the download failed."""
        try:
            response = requests.get(
                url, allow_redirects=True, timeout=TEMPLATE_DOWNLOAD_TIMEOUT_SECONDS
            )
        except requests.exceptions.RequestException as e:
            logger.warning("Failed to download template %s: %s", url, e)
            return None
        if response.status_code != 200:
            logger.warning(
                "Failed to download template %s: status %s", url, response.status_code
            )
            return None
        # The url hash keeps two templates that share a file name from overwriting each other.
        template_dir = templates_dir / hashlib.sha256(url.encode()).hexdigest()[:12]
        template_dir.mkdir(exist_ok=True)
        template_path = template_dir / url.split("/")[-1]
        template_path.write_bytes(response.content)
        return str(template_path)

    def _is_target_already_processed(self, message: m.Message) -> bool:
        """Checks if the target has already been processed before, relies on the redis server."""
        if (
            message.data.get("url") is not None
            or message.data.get("name") is not None
            or message.data.get("endpoint_url") is not None
        ):
            unicity_check_key = self._get_unique_check_key(message)
            if unicity_check_key is None:
                return True

            return self.set_is_member("agent_nuclei_asset", unicity_check_key)
        elif message.data.get("host") is not None:
            port = self._get_port(message)
            return self.ip_network_exists(
                "agent_nuclei_asset",
                self._get_host_network(message),
                lambda ip: f"{ip}_{port}",
            )
        else:
            logger.error("Unknown target %s", message)
            return True

    def _mark_target_as_processed(self, message: m.Message) -> None:
        """Mark the target as processed, relies on the redis server."""
        if (
            message.data.get("url") is not None
            or message.data.get("name") is not None
            or message.data.get("endpoint_url") is not None
        ):
            unicity_check_key = self._get_unique_check_key(message)
            if unicity_check_key is None:
                return

            self.set_add("agent_nuclei_asset", unicity_check_key)
        elif message.data.get("host") is not None:
            port = self._get_port(message)
            self.add_ip_network(
                "agent_nuclei_asset",
                self._get_host_network(message),
                lambda ip: f"{ip}_{port}",
            )
        else:
            logger.error("Unknown target %s", message)
            return

    def _get_host_network(
        self, message: m.Message
    ) -> ipaddress.IPv4Network | ipaddress.IPv6Network:
        """Returns the network of the host, a single address when the message has no mask."""
        host = str(message.data.get("host"))
        mask = message.data.get("mask")
        if mask is None:
            return ipaddress.ip_network(host)
        return ipaddress.ip_network(f"{host}/{mask}", strict=False)

    def _get_unique_check_key(self, message: m.Message) -> str | None:
        """Compute a unique key for a target"""
        if message.data.get("url") is not None:
            target = self._get_target_from_url(message)
            if target is not None:
                return f"{target.schema}_{target.name}_{target.port}"
        elif message.data.get("endpoint_url") is not None:
            target = self._get_target_from_url(message=message, field="endpoint_url")
            if target is not None:
                return f"{target.schema}_{target.name}_{target.port}"
        elif message.data.get("name") is not None:
            port = self._get_port(message)
            schema = self._get_schema(message)
            domain = message.data["name"]
            return f"{schema}_{domain}_{port}"
        return None

    def _get_target_from_url(
        self, message: m.Message, field: str = "url"
    ) -> Target | None:
        """Compute schema and port from a URL"""
        url = message.data[field]
        try:
            parsed_url = parse.urlparse(url)
            parsed_port = parsed_url.port
        except ValueError:
            return None
        if parsed_port is not None and parsed_port <= 0:
            return None
        if parsed_url.scheme not in SCHEME_TO_PORT:
            return None
        domain_name = parsed_url.hostname
        if domain_name is None:
            return None
        schema = parsed_url.scheme or self.args.get("schema")
        schema = cast(str, schema)
        port = parsed_port or 0
        args_port = self._get_port(message)
        port = port or SCHEME_TO_PORT.get(schema) or args_port
        target = Target(name=domain_name, schema=schema, port=port)
        return target

    def _get_port(self, message: m.Message) -> int:
        """Returns the port to be used for the target."""
        if message.data.get("port") is not None:
            return int(message.data["port"])
        else:
            return int(str(self.args.get("port")))

    def _get_schema(self, message: m.Message) -> str:
        """Returns the schema to be used for the target."""
        if message.data.get("schema") is not None:
            if str(message.data["schema"]) in [
                "https?",
                "ssl/https-alt?",
                "ssl/https-alt",
                "https-alt",
                "https-alt?",
            ]:
                return "https"
            else:
                return str(message.data["schema"])
        elif message.data.get("protocol") is not None:
            return str(message.data["protocol"])
        elif self.args.get("https") is True:
            return "https"
        else:
            return "http"

    def prepare_targets(self, message: m.Message) -> list[str]:
        """Prepare targets based on type, if a domain name is provided, port and protocol are collected
        from the config.

        Args:
            message (m.Message): The input message containing information about the target.

        Returns:
            List: A list of targets containing host, port, and scheme information.
        """
        if message.data.get("host") is not None:
            host = str(message.data.get("host"))
            mask = message.data.get("mask")
            if mask is None:
                ip_network = ipaddress.ip_network(host)
            else:
                version = message.data.get("version")
                if version == 4 and int(mask) < IPV4_CIDR_LIMIT:
                    raise ValueError(
                        f"Subnet mask below {IPV4_CIDR_LIMIT} is not supported."
                    )
                if version == 6 and int(mask) < IPV6_CIDR_LIMIT:
                    raise ValueError(
                        f"Subnet mask below {IPV6_CIDR_LIMIT} is not supported."
                    )
                ip_network = ipaddress.ip_network(f"{host}/{mask}", strict=False)
            port = self._get_port(message)
            if ip_network.version == 6:
                return [f"[{h}]:{port}" for h in ip_network.hosts()]
            return [f"{h}:{port}" for h in ip_network.hosts()]

        elif (domain_name := message.data.get("name")) is not None:
            schema = self._get_schema(message)
            port = self._get_port(message)
            if schema == "https" and port not in [443, None]:
                url = f"https://{domain_name}:{port}"
            elif schema == "https":
                url = f"https://{domain_name}"
            elif port == 80:
                url = f"http://{domain_name}"
            elif port is None:
                url = f"{schema}://{domain_name}"
            else:
                url = f"{schema}://{domain_name}:{port}"

            return [url]

        elif (url_temp := message.data.get("url")) is not None:
            return [url_temp]
        elif (endpoint_url := message.data.get("endpoint_url")) is not None:
            return [endpoint_url]
        else:
            return []

    def _run_command(
        self,
        targets: list[str],
        templates: list[str] | None = None,
        run_default_templates: bool = False,
    ) -> None:
        """Run Nuclei command on the provided target using defined or default templates"""
        chunks = [
            targets[x : x + MAX_TARGETS_COMMAND_LINE]
            for x in range(0, len(targets), MAX_TARGETS_COMMAND_LINE)
        ]
        for chunk in chunks:
            command = ["/nuclei/nuclei"]
            if self._proxy is not None:
                command.extend(["-proxy", self._proxy])
            for item in chunk:
                command.extend(["-u", item])
            command.extend(["-j", "-irr", "-silent", "-o", OUTPUT_PATH])
            resolvers_path = write_system_resolvers()
            if resolvers_path is not None:
                command.extend(["-r", resolvers_path])
            command.extend(
                [
                    "-max-host-error",
                    str(self._max_host_error),
                    "-timeout",
                    str(self._request_timeout),
                    "-retries",
                    str(self._request_retries),
                ]
            )
            if run_default_templates is False:
                if templates is not None:
                    for template in templates:
                        if path.exists(template) is True:
                            command.extend(["-t", template])
                if self._template_ids is not None:
                    for template_id in self._template_ids:
                        command.extend(["-id", template_id])

            if len(self._basic_credentials) == 0:
                self._run_nuclei_command(command)
            else:
                for basic_credential in self._basic_credentials:
                    self._run_nuclei_command([*command, "-H", basic_credential.header])

    def _run_nuclei_command(self, command: list[str]) -> None:
        try:
            subprocess.run(
                command,
                capture_output=True,
                check=True,
                timeout=NUCLEI_TIMEOUT_SECONDS,
            )
            self._parse_output()
        except subprocess.CalledProcessError as e:
            logger.error("Error running nuclei %s", e)
        except subprocess.TimeoutExpired as e:
            logger.error("Error running nuclei timed out %s", e)
            self._parse_output()

    def _should_process_target(self, scope_urls_regex: str | None, url: str) -> bool:
        if scope_urls_regex is None:
            return True
        link_in_scan_domain = re.match(scope_urls_regex, url) is not None
        if not link_in_scan_domain:
            logger.warning("link url %s is not in domain %s", url, scope_urls_regex)
        return link_in_scan_domain


if __name__ == "__main__":
    logger.info("starting agent ...")
    AgentNuclei.main()
