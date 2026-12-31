"""Helper for nuclei Agent to complete the scan."""

import concurrent.futures
import ipaddress
import json
import logging
import re
from typing import Any, cast
from urllib import parse

import requests
import tld
import urllib3
from ostorlab.agent.mixins import agent_report_vulnerability_mixin
from ostorlab.assets import domain_name as domain_asset
from ostorlab.assets import ipv4 as ipv4_asset
from ostorlab.assets import ipv6 as ipv6_asset
from rich import logging as rich_logging

logging.basicConfig(
    format="%(message)s",
    datefmt="[%X]",
    handlers=[rich_logging.RichHandler(rich_tracebacks=True)],
    level="INFO",
    force=True,
)
logger = logging.getLogger(__name__)

REACHABILITY_TIMEOUT_SECONDS = 5
REACHABILITY_MAX_WORKERS = 16
HTTP_SCHEMES = ("http://", "https://")

# Value of the nuclei `{{randstr}}` placeholder: a KSUID, new at each run.
RANDSTR_PLACEHOLDER = "{{randstr}}"
RANDSTR_PATTERN = re.compile(r"\b[0-9A-Za-z]{27}\b")

# Reachability probes intentionally skip certificate verification, nuclei does the same.
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)


def _split_url(value: str) -> parse.SplitResult:
    """Split a URL, or a `host:port` value without a scheme, so that its host lands in the network location."""
    parts = parse.urlsplit(value)
    if parts.netloc == "":
        parts = parse.urlsplit(f"//{value}")
    return parts


def _build_ip_vuln_location(
    matched_at: str,
) -> agent_report_vulnerability_mixin.VulnerabilityLocation | None:
    """Build the IPv4 or IPv6 location of a matched-at value whose host is an IP, None when the host is not an IP.

    Covers a bare IP (`1.2.3.4`, `2001:db8::1`), an `ip:port` (`1.2.3.4:443`, `[2001:db8::1]:443`) and a URL on an IP
    (`https://1.2.3.4/path`, `https://[2001:db8::1]:8443/`). The port, when there is one, is kept as metadata.

    Args:
        matched_at: The nuclei `matched-at` value.

    Returns:
        - VulnerabilityLocation on an IPv4 or IPv6 asset, or None.
    """
    port = None
    try:
        ip = ipaddress.ip_address(matched_at)
        host = matched_at
    except ValueError:
        try:
            parts = _split_url(matched_at)
            host = parts.hostname or ""
            ip = ipaddress.ip_address(host)
        except ValueError:
            return None
        try:
            port = parts.port
        except ValueError:
            port = None

    metadata = []
    if port is not None:
        metadata.append(
            agent_report_vulnerability_mixin.VulnerabilityLocationMetadata(
                metadata_type=agent_report_vulnerability_mixin.MetadataType.PORT,
                value=str(port),
            )
        )
    asset: ipv4_asset.IPv4 | ipv6_asset.IPv6
    if ip.version == 4:
        asset = ipv4_asset.IPv4(host=host, version=4, mask="32")
    else:
        asset = ipv6_asset.IPv6(host=host, version=6, mask="128")
    return agent_report_vulnerability_mixin.VulnerabilityLocation(
        asset=asset, metadata=metadata
    )


def _build_url_metadata(
    url: str,
) -> agent_report_vulnerability_mixin.VulnerabilityLocationMetadata:
    """Build the URL metadata of a location, without the query and the fragment."""
    target = parse.urlparse(url)
    full_url = parse.urlunparse((target.scheme, target.netloc, target.path, "", "", ""))
    return agent_report_vulnerability_mixin.VulnerabilityLocationMetadata(
        metadata_type=agent_report_vulnerability_mixin.MetadataType.URL,
        value=full_url,
    )


def build_vuln_location(
    matched_at: str,
) -> agent_report_vulnerability_mixin.VulnerabilityLocation | None:
    """Build VulnerabilityLocation based on the asset.

    A finding on an IP is located on an IPv4 or IPv6 asset: the reporting engine refuses an IP as a domain name.
    A finding on a domain is located on a domain_name asset with its URL as metadata.

    Args:
        matched_at: string.

    Returns:
        - VulnerabilityLocation.
    """
    if matched_at is None or matched_at == "":
        logger.debug("Matched at value is absent.")
        return None
    ip_location = _build_ip_vuln_location(matched_at)
    if ip_location is not None:
        return ip_location

    target = parse.urlparse(matched_at)
    metadata = [_build_url_metadata(matched_at)]
    if target.port is not None:
        metadata.append(
            agent_report_vulnerability_mixin.VulnerabilityLocationMetadata(
                metadata_type=agent_report_vulnerability_mixin.MetadataType.PORT,
                value=str(target.port),
            )
        )
    asset = domain_asset.DomainName(name=prepare_domain_asset(matched_at))
    return agent_report_vulnerability_mixin.VulnerabilityLocation(
        asset=asset, metadata=metadata
    )


def _get_main_domain(value: str) -> str | None:
    """Return the registered domain of a URL or host, None for an IP or an unknown TLD."""
    return tld.get_fld(value, fix_protocol=True, fail_silently=True)


def _is_about_scanned_host(matched_at: str, host: str, result_type: str | None) -> bool:
    """Tell whether a result describes the scanned host and not the server that answered.

    It is the case of a DNS query, and of an HTTP lookup of the main domain of the host at a third party.

    Args:
        matched_at: The nuclei `matched-at` value.
        host: The nuclei `host` value.
        result_type: The nuclei `type` value.

    Returns:
        - True if the finding belongs to the scanned host.
    """
    if result_type == "dns":
        return True
    if result_type != "http":
        return False
    host_domain = _get_main_domain(host)
    matched_domain = _get_main_domain(matched_at)
    if host_domain is None or matched_domain is None or host_domain == matched_domain:
        return False
    # The query is ignored: a redirect to a login page often carries the URL of the scanned host in it.
    path = _split_url(matched_at).path
    # A dot followed by a label means a longer domain, like `example.com.au` for `example.com`.
    pattern = rf"(?<![\w-]){re.escape(host_domain)}(?![\w-]|\.\w)"
    return re.search(pattern, path, re.IGNORECASE) is not None


def _mask_random_labels(name: str, host: str) -> str:
    """Replace the random values of a DNS name by the nuclei placeholder, the labels of the host are kept.

    Args:
        name: The requested DNS name.
        host: The nuclei `host` value.

    Returns:
        - The name, the same at each scan.
    """
    hostname = (_split_url(host).hostname or "").rstrip(".")
    suffix = re.search(rf"{re.escape(hostname)}\.?$", name, re.IGNORECASE)
    end = len(name) if suffix is None else suffix.start()
    return RANDSTR_PATTERN.sub(RANDSTR_PLACEHOLDER, name[:end]) + name[end:]


def _build_host_asset(
    host: str,
) -> domain_asset.DomainName | ipv4_asset.IPv4 | ipv6_asset.IPv6 | None:
    """Build the asset of the nuclei `host` value, None when it is neither an IP nor a domain with a known TLD."""
    ip_location = _build_ip_vuln_location(host)
    if ip_location is not None:
        return cast(ipv4_asset.IPv4 | ipv6_asset.IPv6, ip_location.asset)
    if _get_main_domain(host) is None:
        return None
    return domain_asset.DomainName(name=prepare_domain_asset(host))


def build_result_location(
    matched_at: str, host: str | None, result_type: str | None
) -> agent_report_vulnerability_mixin.VulnerabilityLocation | None:
    """Build the location of a nuclei result.

    A result about the scanned host is located on `host`, with the requested URL as metadata. Any other result is
    located on `matched-at`.

    Args:
        matched_at: The nuclei `matched-at` value.
        host: The nuclei `host` value.
        result_type: The nuclei `type` value.

    Returns:
        - VulnerabilityLocation, or None when `matched_at` is absent.
    """
    location = build_vuln_location(matched_at)
    if location is None or host is None or host == "":
        return location
    if _is_about_scanned_host(matched_at, host, result_type) is False:
        return location
    host_asset = _build_host_asset(host)
    if host_asset is None or host_asset == location.asset:
        return location

    requested = matched_at
    if result_type == "dns":
        # A random name must not change the identity of the finding at each scan.
        requested = _mask_random_labels(matched_at, host)
    return agent_report_vulnerability_mixin.VulnerabilityLocation(
        asset=host_asset, metadata=[_build_url_metadata(requested)]
    )


def prepare_domain_asset(url: str) -> str:
    """Prepares the domain asset object for the given URL.

    Args:
    url: The URL to extract the domain from.

    Returns:
    Optional[domain_asset.DomainName]: A domain asset
    """
    if url is None:
        return ""

    canonized_domain = tld.get_tld(
        url, as_object=True, fix_protocol=True, fail_silently=True
    )

    if canonized_domain is None:
        # The reporting engine refuses a port in a domain name, keep the host only.
        return _split_url(url).hostname or ""

    tld_domain = cast(tld.Result, canonized_domain)
    result_neloc = tld_domain.parsed_url.netloc
    if ":" in result_neloc:
        asset = result_neloc.split(":")[0]
    else:
        asset = result_neloc

    return asset


def sort_dict(d: dict[str, Any] | list[Any]) -> dict[str, Any] | list[Any]:
    """Recursively sort dictionary keys and lists within.

    Args:
        d: The dictionary or list to sort.

    Returns:
        A sorted dictionary or list.
    """
    if isinstance(d, dict):
        return {k: sort_dict(v) for k, v in sorted(d.items())}
    if isinstance(d, list):
        return sorted(
            d,
            key=lambda x: (
                json.dumps(x, sort_keys=True) if isinstance(x, dict) else str(x)
            ),
        )
    return d


def compute_dna(
    vulnerability_title: str,
    vuln_location: agent_report_vulnerability_mixin.VulnerabilityLocation | None,
) -> str:
    """Compute a deterministic, debuggable DNA representation for a vulnerability.

    Args:
        vulnerability_title: The title of the vulnerability.
        vuln_location: The location of the vulnerability.

    Returns:
        A deterministic JSON representation of the vulnerability DNA.
    """
    dna_data: dict[str, Any] = {"title": vulnerability_title}

    if vuln_location is not None:
        location_dict: dict[str, Any] = vuln_location.to_dict()
        sorted_location_dict = sort_dict(location_dict)
        dna_data["location"] = sorted_location_dict

    return json.dumps(dna_data, sort_keys=True)


def is_target_reachable(
    url: str, timeout: float = REACHABILITY_TIMEOUT_SECONDS
) -> bool:
    """Check that a URL answers at the TCP and TLS level with a single request.

    Any HTTP response, whatever its status code, means the host is reachable. A read timeout also counts as
    reachable: the connection was established, the host is only slow, and skipping it could hide findings.

    Args:
        url: Target URL to probe.
        timeout: Connect and read timeout, in seconds.

    Returns:
        - True if the host can be scanned, False if the connection or the TLS handshake fails.
    """
    try:
        # The probe must take the same network path as nuclei, which only uses a proxy when `-proxy` is passed, so
        # the HTTP_PROXY, HTTPS_PROXY and ALL_PROXY environment variables are ignored.
        with requests.Session() as session:
            session.trust_env = False
            with session.get(
                url,
                timeout=timeout,
                allow_redirects=False,
                verify=False,
                stream=True,
            ):
                return True
    except requests.exceptions.ReadTimeout:
        return True
    except requests.exceptions.RequestException as e:
        logger.info("target %s is unreachable: %s", url, e)
        return False


def filter_reachable_targets(
    targets: list[str], timeout: float = REACHABILITY_TIMEOUT_SECONDS
) -> list[str]:
    """Drop the HTTP(S) targets that can't be connected to, keep every other target untouched.

    Targets without an explicit http or https scheme, like `ip:port`, are always kept because the protocol to
    probe is unknown.

    Args:
        targets: Targets about to be passed to nuclei.
        timeout: Timeout of each probe, in seconds.

    Returns:
        - The targets worth scanning, in their original order.
    """
    to_probe = [t for t in targets if t.startswith(HTTP_SCHEMES)]
    if len(to_probe) == 0:
        return targets
    with concurrent.futures.ThreadPoolExecutor(
        max_workers=REACHABILITY_MAX_WORKERS
    ) as executor:
        results = dict(
            zip(
                to_probe,
                executor.map(lambda t: is_target_reachable(t, timeout), to_probe),
            )
        )
    return [t for t in targets if results.get(t, True) is True]
