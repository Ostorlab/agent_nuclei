"""Unittests for nuclei class."""

import json
import pathlib
import subprocess
from typing import Any
from unittest import mock

import pytest
import requests_mock as rq_mock
from ostorlab.agent.message import message
from ostorlab.agent.mixins import agent_report_vulnerability_mixin
from pytest_mock import plugin

from agent import agent_nuclei, helpers


@mock.patch("agent.agent_nuclei.OUTPUT_PATH", "./tests/result_nuclei.json")
def testAgentNuclei_whenBinaryAvailable_RunScan(
    scan_message: message.Message,
    nuclei_agent_no_url_scope: agent_nuclei.AgentNuclei,
    mocker: plugin.MockerFixture,
) -> None:
    """Tests running the agent and parsing the json output."""
    mocker.patch("subprocess.run", return_value=None)
    mock_report_vulnerability = mocker.patch(
        "agent.agent_nuclei.AgentNuclei.report_vulnerability", return_value=None
    )

    nuclei_agent_no_url_scope.process(scan_message)

    mock_report_vulnerability.assert_called_once()
    assert (
        mock_report_vulnerability.call_args.kwargs["entry"].cvss_v3_vector
        == "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N"
    )
    assert (
        """**Matcher**: `ats`"""
        in mock_report_vulnerability.call_args.kwargs["technical_detail"]
    )
    assert (
        "Author" not in mock_report_vulnerability.call_args.kwargs["technical_detail"]
    )
    assert (
        mock_report_vulnerability.call_args.kwargs["risk_rating"]
        == agent_report_vulnerability_mixin.RiskRating.INFO
    )
    assert (
        mock_report_vulnerability.call_args.kwargs["dna"]
        == '{"location": {"domain_name": {"name": "web.com"}, "metadata": [{"type": "URL", "value": "https://web.com/"}]}, "title": "WAF Detection"}'
    )


@mock.patch("agent.agent_nuclei.OUTPUT_PATH", "./tests/result_nuclei.json")
def testAgentNuclei_whenUrlTemplatesGiven_RunScan(
    requests_mock: rq_mock.mocker.Mocker,
    scan_message: message.Message,
    nuclei_agent_args: agent_nuclei.AgentNuclei,
    mocker: plugin.MockerFixture,
) -> None:
    """Tests running the agent and parsing the json output."""
    run_command_mock = mocker.patch("subprocess.run", return_value=None)
    mocker.patch("os.path.exists", return_value=True)
    requests_mock.get(
        "https://raw.githubusercontent.com/Ostorlab/main/templates/CVE1.yaml",
        content=b"test1",
    )
    requests_mock.get(
        "https://raw.githubusercontent.com/Ostorlab/main/templates/CVE2.yaml",
        content=b"test2",
    )
    mock_report_vulnerability = mocker.patch(
        "agent.agent_nuclei.AgentNuclei.report_vulnerability", return_value=None
    )

    nuclei_agent_args.process(scan_message)

    run_command_mock.assert_called()
    run_command_args = run_command_mock.call_args_list
    assert run_command_args[1][0][0] == [
        "/nuclei/nuclei",
        "-u",
        "209.235.136.112:443",
        "-j",
        "-irr",
        "-silent",
        "-o",
        "./tests/result_nuclei.json",
        "-max-host-error",
        "10",
        "-timeout",
        "7",
        "-retries",
        "1",
    ]
    command = " ".join(run_command_args[0].args[0])
    assert "/nuclei/nuclei" in command
    assert "-u" in command
    assert "209.235.136.112:443" in command
    assert "-j" in command
    assert "-irr" in command
    assert "-silent" in command
    assert "-o" in command
    assert "./tests/result_nuclei.json" in command
    assert "CVE1.yaml" in command
    assert "-t" in command
    assert "CVE2.yaml" in command
    mock_report_vulnerability.assert_called()


@mock.patch("agent.agent_nuclei.OUTPUT_PATH", "./tests/result_nuclei.json")
def testAgentNuclei_whenLinkMessageGiven_NotScan(
    scan_message_link_2: message.Message,
    nuclei_agent: agent_nuclei.AgentNuclei,
    mocker: plugin.MockerFixture,
) -> None:
    """Tests running the agent and parsing the json output."""
    run_command_mock = mocker.patch("subprocess.run", return_value=None)
    mocker.patch("os.path.exists", return_value=True)

    nuclei_agent.process(scan_message_link_2)

    run_command_mock.assert_not_called()


@mock.patch("agent.agent_nuclei.OUTPUT_PATH", "./tests/result_nuclei.json")
def testAgentNuclei_whenDomainNameGiven_NotScan(
    scan_message_domain_2: message.Message,
    nuclei_agent: agent_nuclei.AgentNuclei,
    mocker: plugin.MockerFixture,
) -> None:
    """Tests running the agent and parsing the json output."""
    run_command_mock = mocker.patch("subprocess.run", return_value=None)
    mocker.patch("os.path.exists", return_value=True)

    nuclei_agent.process(scan_message_domain_2)

    run_command_mock.assert_not_called()


@mock.patch("agent.agent_nuclei.OUTPUT_PATH", "./tests/result_nuclei.json")
def testAgentNuclei_whenTemplatesProvided_scansAppWithTemplate(
    requests_mock: rq_mock.mocker.Mocker,
    scan_message: message.Message,
    nuclei_agent_args: agent_nuclei.AgentNuclei,
    mocker: plugin.MockerFixture,
) -> None:
    """Tests running the agent and parsing the json output."""
    run_command_mock = mocker.patch("subprocess.run", return_value=None)
    mocker.patch("os.path.exists", return_value=True)
    requests_mock.get(
        "https://raw.githubusercontent.com/Ostorlab/main/templates/CVE1.yaml",
        content=b"test1",
    )
    requests_mock.get(
        "https://raw.githubusercontent.com/Ostorlab/main/templates/CVE2.yaml",
        content=b"test2",
    )
    mocker.patch(
        "agent.agent_nuclei.AgentNuclei.report_vulnerability", return_value=None
    )

    nuclei_agent_args.process(scan_message)

    run_command_mock.assert_called()
    run_command_args = run_command_mock.call_args_list
    command = " ".join(run_command_args[0].args[0])
    assert "/nuclei/nuclei" in command
    assert "-u" in command
    assert "209.235.136.112" in command
    assert "-j" in command
    assert "-irr" in command
    assert "-silent" in command
    assert "-o" in command
    assert "./tests/result_nuclei.json" in command
    assert "-t" in command
    assert "CVE1.yaml" in command
    assert "-t" in command
    assert "CVE2.yaml" in command

    assert run_command_args[1].args == (
        [
            "/nuclei/nuclei",
            "-u",
            "209.235.136.112:443",
            "-j",
            "-irr",
            "-silent",
            "-o",
            "./tests/result_nuclei.json",
            "-max-host-error",
            "10",
            "-timeout",
            "7",
            "-retries",
            "1",
        ],
    )


@mock.patch("agent.agent_nuclei.OUTPUT_PATH", "./tests/result_nuclei.json")
def testAgentNuclei_whenMessageIsIpRange_scanMultipleTargets(
    requests_mock: rq_mock.mocker.Mocker,
    scan_message_network_range: message.Message,
    nuclei_agent_no_url_scope: agent_nuclei.AgentNuclei,
    mocker: plugin.MockerFixture,
) -> None:
    """Tests running the agent and parsing the json output."""
    run_command_mock = mocker.patch("subprocess.run", return_value=None)
    mocker.patch("os.path.exists", return_value=True)
    requests_mock.get(
        "https://raw.githubusercontent.com/Ostorlab/main/templates/CVE1.yaml",
        content=b"test1",
    )
    requests_mock.get(
        "https://raw.githubusercontent.com/Ostorlab/main/templates/CVE2.yaml",
        content=b"test2",
    )
    mocker.patch(
        "agent.agent_nuclei.AgentNuclei.report_vulnerability", return_value=None
    )

    nuclei_agent_no_url_scope.process(scan_message_network_range)

    run_command_mock.assert_called()
    run_command_args = run_command_mock.call_args_list
    assert "209.235.136.113:443" in run_command_args[0].args[0]
    assert "209.235.136.121:443" in run_command_args[0].args[0]


@mock.patch("agent.agent_nuclei.OUTPUT_PATH", "./tests/result_nuclei.json")
def testAgentNuclei_whenMessageIsDomain_scanMultipleTargets(
    requests_mock: rq_mock.mocker.Mocker,
    scan_message_domain: message.Message,
    nuclei_agent: agent_nuclei.AgentNuclei,
    mocker: plugin.MockerFixture,
) -> None:
    """Tests running the agent and parsing the json output."""
    run_command_mock = mocker.patch("subprocess.run", return_value=None)
    mocker.patch("os.path.exists", return_value=True)
    requests_mock.get(
        "https://raw.githubusercontent.com/Ostorlab/main/templates/CVE1.yaml",
        content=b"test1",
    )
    requests_mock.get(
        "https://raw.githubusercontent.com/Ostorlab/main/templates/CVE2.yaml",
        content=b"test2",
    )
    mocker.patch(
        "agent.agent_nuclei.AgentNuclei.report_vulnerability", return_value=None
    )

    nuclei_agent.process(scan_message_domain)

    run_command_mock.assert_called()
    run_command_args = run_command_mock.call_args_list
    assert "https://apple.com" in run_command_args[0].args[0]


@mock.patch("agent.agent_nuclei.OUTPUT_PATH", "./tests/result_nuclei.json")
def testAgentNuclei_whenMessageIsLargeIpRange_scanMultipleTargets(
    requests_mock: rq_mock.mocker.Mocker,
    scan_message_large_network_range: message.Message,
    nuclei_agent_no_url_scope: agent_nuclei.AgentNuclei,
    mocker: plugin.MockerFixture,
) -> None:
    """Tests running the agent and parsing the json output."""
    run_command_mock = mocker.patch("subprocess.run", return_value=None)
    mocker.patch("os.path.exists", return_value=True)
    requests_mock.get(
        "https://raw.githubusercontent.com/Ostorlab/main/templates/CVE1.yaml",
        content=b"test1",
    )
    requests_mock.get(
        "https://raw.githubusercontent.com/Ostorlab/main/templates/CVE2.yaml",
        content=b"test2",
    )
    mocker.patch(
        "agent.agent_nuclei.AgentNuclei.report_vulnerability", return_value=None
    )

    nuclei_agent_no_url_scope.process(scan_message_large_network_range)

    run_command_mock.assert_called()
    run_command_args = run_command_mock.call_args_list
    assert "209.235.0.1:443" in run_command_args[0].args[0]
    assert "209.235.0.15:443" in run_command_args[1].args[0]


@mock.patch("agent.agent_nuclei.OUTPUT_PATH", "./tests/result_nuclei.json")
def testAgentNuclei_whenLinkScanned_emitsExactIpWhereVulnWasFound(
    nuclei_agent_no_url_scope: agent_nuclei.AgentNuclei,
    agent_mock: list[message.Message],
    ip_small_range_message: message.Message,
    mocker: plugin.MockerFixture,
) -> None:
    mocker.patch("subprocess.run", return_value=None)

    nuclei_agent_no_url_scope.process(ip_small_range_message)

    assert "v3.report.vulnerability" in [a.selector for a in agent_mock]
    assert (
        agent_mock[0].data["vulnerability_location"]["domain_name"]["name"] == "web.com"
    )
    assert agent_mock[0].data["vulnerability_location"]["metadata"] == [
        {"type": "URL", "value": "https://web.com/"}
    ]


@mock.patch("agent.agent_nuclei.OUTPUT_PATH", "./tests/result_nuclei_non_domain.json")
def testAgentNuclei_whenDomainDoesntExist_emitsDomainAsIs(
    nuclei_agent_no_url_scope: agent_nuclei.AgentNuclei,
    agent_mock: list[message.Message],
    ip_small_range_message: message.Message,
    mocker: plugin.MockerFixture,
) -> None:
    mocker.patch("subprocess.run", return_value=None)

    nuclei_agent_no_url_scope.process(ip_small_range_message)

    assert "v3.report.vulnerability" in [a.selector for a in agent_mock]
    assert (
        agent_mock[0].data["vulnerability_location"]["domain_name"]["name"]
        == "web.comx"
    )
    assert agent_mock[0].data["vulnerability_location"]["metadata"] == [
        {"type": "URL", "value": "https://web.comx/"}
    ]


@mock.patch("agent.agent_nuclei.OUTPUT_PATH", "./tests/result_nuclei_domain.json")
def testAgentNuclei_whenDomainScanned_emitsExactDomainWhereVulnWasFound(
    nuclei_agent_no_url_scope: agent_nuclei.AgentNuclei,
    agent_mock: list[message.Message],
    ip_small_range_message: message.Message,
    mocker: plugin.MockerFixture,
) -> None:
    mocker.patch("subprocess.run", return_value=None)

    nuclei_agent_no_url_scope.process(ip_small_range_message)

    assert "v3.report.vulnerability" in [a.selector for a in agent_mock]
    assert (
        agent_mock[0].data["vulnerability_location"]["domain_name"]["name"] == "web.com"
    )
    assert agent_mock[0].data["vulnerability_location"]["metadata"] == [
        {"type": "URL", "value": "web.com"}
    ]


@mock.patch("agent.agent_nuclei.OUTPUT_PATH", "./tests/result_nuclei_wildcard_dns.json")
def testAgentNuclei_whenDnsTestNameMatched_emitsFindingOnScannedDomain(
    nuclei_agent_no_url_scope: agent_nuclei.AgentNuclei,
    agent_mock: list[message.Message],
    scan_message_domain: message.Message,
    mocker: plugin.MockerFixture,
) -> None:
    mocker.patch("subprocess.run", return_value=None)

    nuclei_agent_no_url_scope.process(scan_message_domain)

    assert agent_mock[0].data["vulnerability_location"] == {
        "domain_name": {"name": "shop.example.com"},
        "metadata": [
            {"type": "URL", "value": "{{randstr}}-{{randstr}}.shop.example.com"}
        ],
    }
    assert "3Rand0mNameAbCdEfGhIjKlMnOp" not in agent_mock[0].data["dna"]
    assert (
        "3Rand0mNameAbCdEfGhIjKlMnOp-3Rand0mNameAbCdEfGhIjKlMnOp.shop.example.com"
        in agent_mock[0].data["technical_detail"]
    )


@mock.patch(
    "agent.agent_nuclei.OUTPUT_PATH", "./tests/result_nuclei_azure_domain_tenant.json"
)
def testAgentNuclei_whenDomainLookedUpAtThirdParty_emitsFindingOnScannedDomain(
    nuclei_agent_no_url_scope: agent_nuclei.AgentNuclei,
    agent_mock: list[message.Message],
    scan_message_domain: message.Message,
    mocker: plugin.MockerFixture,
) -> None:
    mocker.patch("subprocess.run", return_value=None)

    nuclei_agent_no_url_scope.process(scan_message_domain)

    assert agent_mock[0].data["vulnerability_location"] == {
        "domain_name": {"name": "careers.example.com"},
        "metadata": [
            {
                "type": "URL",
                "value": "https://login.microsoftonline.com:443/example.com/v2.0/.well-known/openid-configuration",
            }
        ],
    }


@mock.patch("agent.agent_nuclei.OUTPUT_PATH", "./tests/result_nuclei_ip.json")
def testAgentNuclei_whenIpScanned_emitsExactIpWhereVulnWasFound(
    nuclei_agent_no_url_scope: agent_nuclei.AgentNuclei,
    agent_mock: list[message.Message],
    ip_small_range_message: message.Message,
    mocker: plugin.MockerFixture,
) -> None:
    mocker.patch("subprocess.run", return_value=None)

    nuclei_agent_no_url_scope.process(ip_small_range_message)

    assert "v3.report.vulnerability" in [a.selector for a in agent_mock]
    assert ["ipv4"] in [
        list(a.data.get("vulnerability_location", {}).keys()) for a in agent_mock
    ]
    assert agent_mock[0].data["vulnerability_location"] == {
        "ipv4": {"host": "45.33.32.83", "mask": "32", "version": 4}
    }


@mock.patch("agent.agent_nuclei.OUTPUT_PATH", "./tests/result_nuclei_ip_url.json")
def testAgentNuclei_whenFindingOnIpUrl_emitsIpv4Location(
    nuclei_agent_no_url_scope: agent_nuclei.AgentNuclei,
    agent_mock: list[message.Message],
    scan_message_domain: message.Message,
    mocker: plugin.MockerFixture,
) -> None:
    mocker.patch("subprocess.run", return_value=None)

    nuclei_agent_no_url_scope.process(scan_message_domain)

    assert agent_mock[0].data["vulnerability_location"] == {
        "ipv4": {"host": "203.0.113.10", "mask": "32", "version": 4}
    }
    assert agent_mock[0].data["dna"] == (
        '{"location": {"ipv4": {"host": "203.0.113.10", "mask": "32", "version": 4}, "metadata": []}, '
        '"title": "Wappalyzer Technology Detection"}'
    )


@mock.patch("agent.agent_nuclei.OUTPUT_PATH", "./tests/result_nuclei_ipv6.json")
def testAgentNuclei_whenIpv6Scanned_emitsExactIpWhereVulnWasFound(
    nuclei_agent_no_url_scope: agent_nuclei.AgentNuclei,
    agent_mock: list[message.Message],
    ip_small_range_message: message.Message,
    mocker: plugin.MockerFixture,
) -> None:
    mocker.patch("subprocess.run", return_value=None)

    nuclei_agent_no_url_scope.process(ip_small_range_message)

    assert "v3.report.vulnerability" in [a.selector for a in agent_mock]
    assert ["ipv6"] in [
        list(a.data.get("vulnerability_location", {}).keys()) for a in agent_mock
    ]
    assert agent_mock[0].data["vulnerability_location"] == {
        "ipv6": {
            "host": "FE80:CD00:0000:0CDE:1257:0000:211E:729C",
            "mask": "128",
            "version": 6,
        }
    }


@mock.patch("agent.agent_nuclei.OUTPUT_PATH", "./tests/result_nuclei_ip_port.json")
def testAgentNuclei_whenIpWithPortScanned_emitsExactIpWhereVulnWasFound(
    nuclei_agent_no_url_scope: agent_nuclei.AgentNuclei,
    agent_mock: list[message.Message],
    ip_small_range_message: message.Message,
    mocker: plugin.MockerFixture,
) -> None:
    mocker.patch("subprocess.run", return_value=None)

    nuclei_agent_no_url_scope.process(ip_small_range_message)

    assert "v3.report.vulnerability" in [a.selector for a in agent_mock]
    assert ["ipv4", "metadata"] in [
        list(a.data.get("vulnerability_location", {}).keys()) for a in agent_mock
    ]
    assert agent_mock[0].data["vulnerability_location"] == {
        "ipv4": {"host": "45.33.32.83", "mask": "32", "version": 4},
        "metadata": [{"value": "55", "type": "PORT"}],
    }


@mock.patch("agent.agent_nuclei.OUTPUT_PATH", "./tests/result_nuclei_with_port.json")
def testAgentNuclei_whenLocationHasDomainAndPort_reportedLocationShouldOnlyHaveName(
    nuclei_agent_no_url_scope: agent_nuclei.AgentNuclei,
    agent_mock: list[message.Message],
    ip_small_range_message: message.Message,
    mocker: plugin.MockerFixture,
) -> None:
    mocker.patch("subprocess.run", return_value=None)

    nuclei_agent_no_url_scope.process(ip_small_range_message)

    assert "v3.report.vulnerability" in [a.selector for a in agent_mock]
    assert ["domain_name", "metadata"] in [
        list(a.data.get("vulnerability_location", {}).keys()) for a in agent_mock
    ]
    assert (
        agent_mock[0].data["vulnerability_location"]["domain_name"]["name"] == "web.com"
    )
    assert (
        any(
            metadata["type"] == "PORT" and metadata["value"] == "443"
            for metadata in agent_mock[0].data["vulnerability_location"]["metadata"]
        )
        is True
    )
    assert (
        any(
            metadata["type"] == "URL" and metadata["value"] == "https://web.com:443/"
            for metadata in agent_mock[0].data["vulnerability_location"]["metadata"]
        )
        is True
    )


@mock.patch("agent.agent_nuclei.OUTPUT_PATH", "./tests/result_nuclei_domain_port.json")
def testAgentNuclei_whenMessageIsDomainWithPort_scanMultipleTargets(
    nuclei_agent_no_url_scope: agent_nuclei.AgentNuclei,
    scan_message_domain: message.Message,
    agent_mock: list[message.Message],
    nuclei_agent: agent_nuclei.AgentNuclei,
    mocker: plugin.MockerFixture,
) -> None:
    mocker.patch("subprocess.run", return_value=None)

    nuclei_agent_no_url_scope.process(scan_message_domain)

    assert "v3.report.vulnerability" in [a.selector for a in agent_mock]
    assert (
        agent_mock[0].data["vulnerability_location"]["domain_name"]["name"]
        == "example.com"
    )
    assert agent_mock[0].data["vulnerability_location"]["metadata"] == [
        {"type": "URL", "value": "example.com:8080"}
    ]


@mock.patch("agent.agent_nuclei.OUTPUT_PATH", "./tests/result_nuclei_domain_query.json")
def testAgentNuclei_whenMessageIsDomainWithQuery_vulnLocationMetadataDoesNotContainQuery(
    nuclei_agent_no_url_scope: agent_nuclei.AgentNuclei,
    scan_message_domain_query: message.Message,
    agent_mock: list[message.Message],
    mocker: plugin.MockerFixture,
) -> None:
    """Tests running the agent and parsing the json output."""
    mocker.patch("subprocess.run", return_value=None)

    nuclei_agent_no_url_scope.process(scan_message_domain_query)

    assert "v3.report.vulnerability" in [a.selector for a in agent_mock]
    assert (
        agent_mock[0].data["vulnerability_location"]["domain_name"]["name"]
        == "apple.com"
    )
    assert agent_mock[0].data["vulnerability_location"]["metadata"] == [
        {"type": "URL", "value": "apple.com/path/to/something/"}
    ]


@pytest.mark.parametrize(
    "url, domain_name",
    [
        ("www.example.com", "www.example.com"),
        ("www.example.com:80", "www.example.com"),
        ("https://www.example.com", "www.example.com"),
        ("https://www.example.com:80", "www.example.com"),
        ("example.com:80", "example.com"),
        ("example.com", "example.com"),
    ],
)
def testPrepareDomainAsset_whenUrlGiven_returnsDomainAsset(
    url: str, domain_name: str
) -> None:
    assert helpers.prepare_domain_asset(url) == domain_name


@mock.patch(
    "agent.agent_nuclei.OUTPUT_PATH", "./tests/result_nuclei_matched_at_empty.json"
)
def testAgentNuclei_whenMacthedAtIsInvalid_reportVuln(
    nuclei_agent_no_url_scope: agent_nuclei.AgentNuclei,
    scan_message_domain: message.Message,
    agent_mock: list[message.Message],
    nuclei_agent: agent_nuclei.AgentNuclei,
    mocker: plugin.MockerFixture,
) -> None:
    mocker.patch("subprocess.run", return_value=None)

    nuclei_agent_no_url_scope.process(scan_message_domain)

    assert "v3.report.vulnerability" in [a.selector for a in agent_mock]
    assert agent_mock[0].data.get("vulnerability_location") is None


@mock.patch("agent.agent_nuclei.OUTPUT_PATH", "./tests/result_nuclei.json")
def testAgentNuclei_whenProcessFailed_agentNotCrash(
    requests_mock: rq_mock.mocker.Mocker,
    scan_message: message.Message,
    nuclei_agent_args: agent_nuclei.AgentNuclei,
    mocker: plugin.MockerFixture,
) -> None:
    """Tests running the agent and parsing the json output."""
    run_command_mock = mocker.patch(
        "subprocess.run",
        side_effect=subprocess.CalledProcessError(
            1,
            "/nuclei/nuclei -u 209.235.136.112 -json -irr -silent -o ./tests/result_nuclei.json-json -irr "
            "-silent -o ./tests/result_nuclei.json",
        ),
    )
    mocker.patch("os.path.exists", return_value=True)
    requests_mock.get(
        "https://raw.githubusercontent.com/Ostorlab/main/templates/CVE1.yaml",
        content=b"test1",
    )
    requests_mock.get(
        "https://raw.githubusercontent.com/Ostorlab/main/templates/CVE2.yaml",
        content=b"test2",
    )
    mock_report_vulnerability = mocker.patch(
        "agent.agent_nuclei.AgentNuclei.report_vulnerability", return_value=None
    )

    nuclei_agent_args.process(scan_message)

    run_command_mock.assert_called()
    run_command_args = run_command_mock.call_args_list
    assert "/nuclei/nuclei" in run_command_args[1][0][0]
    assert mock_report_vulnerability.call_count == 0


@mock.patch("agent.agent_nuclei.OUTPUT_PATH", "./tests/result_nuclei.json")
def testAgentNuclei_whenProcessTimesOut_salvagesExistingOutput(
    scan_message: message.Message,
    nuclei_agent_no_url_scope: agent_nuclei.AgentNuclei,
    mocker: plugin.MockerFixture,
) -> None:
    """Tests running the agent when nuclei times out, ensuring output is salvaged and agent does not crash."""
    run_command_mock = mocker.patch(
        "subprocess.run",
        side_effect=subprocess.TimeoutExpired(
            cmd="/nuclei/nuclei",
            timeout=1800,
        ),
    )
    mock_report_vulnerability = mocker.patch(
        "agent.agent_nuclei.AgentNuclei.report_vulnerability", return_value=None
    )

    nuclei_agent_no_url_scope.process(scan_message)

    run_command_mock.assert_called()
    assert mock_report_vulnerability.call_count == 1


@mock.patch("agent.agent_nuclei.OUTPUT_PATH", "./tests/result_nuclei_empty.json")
def testAgentNuclei_whenProcessTimesOutAndEmptyOutput_agentNotCrash(
    scan_message: message.Message,
    nuclei_agent_no_url_scope: agent_nuclei.AgentNuclei,
    mocker: plugin.MockerFixture,
) -> None:
    """Tests running the agent when nuclei times out with empty output, ensuring agent does not crash."""
    run_command_mock = mocker.patch(
        "subprocess.run",
        side_effect=subprocess.TimeoutExpired(
            cmd="/nuclei/nuclei",
            timeout=1800,
        ),
    )
    mock_report_vulnerability = mocker.patch(
        "agent.agent_nuclei.AgentNuclei.report_vulnerability", return_value=None
    )

    nuclei_agent_no_url_scope.process(scan_message)

    run_command_mock.assert_called()
    assert mock_report_vulnerability.call_count == 0


@mock.patch("agent.agent_nuclei.OUTPUT_PATH", "./tests/result_nuclei_empty.json")
def testAgentNuclei_whenRunCommand_timeoutPassedToSubprocess(
    scan_message: message.Message,
    nuclei_agent_no_url_scope: agent_nuclei.AgentNuclei,
    mocker: plugin.MockerFixture,
) -> None:
    """Tests that subprocess.run is called with the expected timeout of 30 minutes (1800s)."""
    run_command_mock = mocker.patch("subprocess.run", return_value=None)

    nuclei_agent_no_url_scope.process(scan_message)

    run_command_mock.assert_called()
    for call in run_command_mock.call_args_list:
        assert call.kwargs.get("timeout") == 1800


def testAgentNuclei_whenMessageIsDomainWithUnsupportedSchema_shouldNotScan(
    nuclei_agent_no_url_scope: agent_nuclei.AgentNuclei,
    agent_mock: list[message.Message],
    mocker: plugin.MockerFixture,
) -> None:
    """Tests when the message is a domain with unsupported schema, the agent should not scan it."""

    # Prepare
    subprocess_mock = mocker.patch("subprocess.run", return_value=None)
    input_selector = "v3.asset.link"
    input_data = {"url": "mailto://me@google.com", "method": "GET"}
    link_msg = message.Message.from_data(selector=input_selector, data=input_data)

    # Act
    nuclei_agent_no_url_scope.process(link_msg)

    # Assert
    assert len(agent_mock) == 0
    assert subprocess_mock.call_count == 0


@mock.patch("agent.agent_nuclei.OUTPUT_PATH", "./tests/result_nuclei_critical.json")
def testAgentNuclei_whenNucleiReportsCriticalFinding_emitsCriticalVulnerability(
    scan_message: message.Message,
    nuclei_agent_no_url_scope: agent_nuclei.AgentNuclei,
    mocker: plugin.MockerFixture,
) -> None:
    """Tests running the agent and parsing the json output."""
    mocker.patch("subprocess.run", return_value=None)
    mock_report_vulnerability = mocker.patch(
        "agent.agent_nuclei.AgentNuclei.report_vulnerability", return_value=None
    )

    nuclei_agent_no_url_scope.process(scan_message)

    mock_report_vulnerability.assert_called_once()
    assert (
        mock_report_vulnerability.call_args.kwargs["entry"].cvss_v3_vector
        == "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N"
    )
    assert (
        """**Matcher**: `ats`"""
        in mock_report_vulnerability.call_args.kwargs["technical_detail"]
    )
    assert (
        "Author" not in mock_report_vulnerability.call_args.kwargs["technical_detail"]
    )
    assert (
        mock_report_vulnerability.call_args.kwargs["risk_rating"]
        == agent_report_vulnerability_mixin.RiskRating.CRITICAL
    )


@mock.patch(
    "agent.agent_nuclei.OUTPUT_PATH", "./tests/result_nuclei_low_weak_cipher.json"
)
def testAgentNuclei_whenNucleiProcessLink_emitsTechnicalDetailWithLink(
    scan_message_link: message.Message,
    nuclei_agent_no_url_scope: agent_nuclei.AgentNuclei,
    mocker: plugin.MockerFixture,
) -> None:
    """Tests running the agent technical detail for link to have correct scheme."""
    mocker.patch("subprocess.run", return_value=None)
    mock_report_vulnerability = mocker.patch(
        "agent.agent_nuclei.AgentNuclei.report_vulnerability", return_value=None
    )

    nuclei_agent_no_url_scope.process(scan_message_link)

    mock_report_vulnerability.assert_called_once()
    assert (
        "`api.mixpanel.com:443`"
        in mock_report_vulnerability.call_args.kwargs["technical_detail"]
    )
    assert (
        """**Matcher**: `tls-1.1`"""
        in mock_report_vulnerability.call_args.kwargs["technical_detail"]
    )
    assert (
        "Author" not in mock_report_vulnerability.call_args.kwargs["technical_detail"]
    )
    assert (
        mock_report_vulnerability.call_args.kwargs["risk_rating"]
        == agent_report_vulnerability_mixin.RiskRating.LOW
    )


@pytest.mark.parametrize(
    "test_message",
    [
        message.Message.from_data(
            "v3.asset.ip.v4",
            data={"host": "209.235.136.112", "mask": "32", "version": 4},
        ),
        message.Message.from_data(
            "v3.asset.ip.v4",
            data={"host": "209.235.136.112", "mask": "16", "version": 4},
        ),
        message.Message.from_data(
            "v3.asset.link", data={"url": "https://apple.com", "method": "GET"}
        ),
        message.Message.from_data("v3.asset.domain_name", data={"name": "apple.com"}),
    ],
)
@mock.patch("agent.agent_nuclei.OUTPUT_PATH", "../tests/result_nuclei.json")
def testAgentNuclei_whenSameMessageSentTwice_shouldScanOnlyOnce(
    test_message: message.Message,
    nuclei_agent_args: agent_nuclei.AgentNuclei,
    mocker: plugin.MockerFixture,
) -> None:
    """Test nuclei agent should not scan the same message twice."""
    prepare_target_mock = mocker.patch("agent.agent_nuclei.AgentNuclei.prepare_targets")

    nuclei_agent_args.process(test_message)
    nuclei_agent_args.process(test_message)

    prepare_target_mock.assert_called_once()


@mock.patch("agent.agent_nuclei.OUTPUT_PATH", "../tests/result_nuclei.json")
def testAgentNuclei_whenUnknownTarget_shouldntBeProcessed(
    nuclei_agent_args: agent_nuclei.AgentNuclei,
    mocker: plugin.MockerFixture,
) -> None:
    """Test nuclei agent should not scan message with unknown target."""
    prepare_target_mock = mocker.patch("agent.agent_nuclei.AgentNuclei.prepare_targets")
    msg = message.Message.from_data(
        "v3.asset.file", data={"path": "libagora-crypto.so"}
    )

    nuclei_agent_args.process(msg)

    prepare_target_mock.assert_not_called()


@mock.patch("agent.agent_nuclei.OUTPUT_PATH", "./tests/result_nuclei_empty.json")
def testAgentNuclei_whenBasicCredentialProvided_shouldRunCommandWithBasicAuthHeader(
    scan_message_link_with_basic_credential: message.Message,
    nuclei_agent_no_url_scope: agent_nuclei.AgentNuclei,
    mocker: plugin.MockerFixture,
) -> None:
    """Ensure that AgentNuclei runs the nuclei command with the basic Auth header when basic credentials are given."""
    run_command_mock = mocker.patch("subprocess.run", return_value=None)

    nuclei_agent_no_url_scope.process(scan_message_link_with_basic_credential)

    run_command_mock.assert_called()
    run_command_args = run_command_mock.call_args_list
    assert "-H" in run_command_args[0].args[0]
    assert (
        "Authorization: Basic dXNlcm5hbWU6ZHVtbXlfdmFsdWU="
        in run_command_args[0].args[0]
    )


@mock.patch("agent.agent_nuclei.OUTPUT_PATH", "./tests/result_nuclei_empty.json")
def testAgentNuclei_whenBasicCredentialNotProvided_shouldRunCommandWithoutBasicAuthHeader(
    scan_message_link_2: message.Message,
    nuclei_agent_no_url_scope: agent_nuclei.AgentNuclei,
    mocker: plugin.MockerFixture,
) -> None:
    """Ensure that AgentNuclei runs the nuclei command without a basic Auth header when basic credentials are not
    given."""
    run_command_mock = mocker.patch("subprocess.run", return_value=None)

    nuclei_agent_no_url_scope.process(scan_message_link_2)

    run_command_mock.assert_called()
    run_command_args = run_command_mock.call_args_list
    assert "-H" not in run_command_args[0].args[0]


@mock.patch("agent.agent_nuclei.OUTPUT_PATH", "./tests/result_nuclei_empty.json")
def testAgentNuclei_whenBasicCredentialProvidedFromArgs_shouldRunCommandWithBasicAuthHeader(
    scan_message_link_2: message.Message,
    nuclei_agent_with_basic_credentials: agent_nuclei.AgentNuclei,
    mocker: plugin.MockerFixture,
) -> None:
    """Ensure that AgentNuclei runs the nuclei command with the basic Auth header when basic credentials are given
    from args."""
    run_command_mock = mocker.patch("subprocess.run", return_value=None)

    nuclei_agent_with_basic_credentials.process(scan_message_link_2)

    run_command_mock.assert_called()
    run_command_args = run_command_mock.call_args_list
    assert "-H" in run_command_args[0].args[0]
    assert "-H" in run_command_args[0].args[0]
    assert (
        "Authorization: Basic dXNlcm5hbWU6ZHVtbXlfdmFsdWU="
        in run_command_args[0].args[0]
    )


@mock.patch("agent.agent_nuclei.OUTPUT_PATH", "./tests/result_nuclei.json")
def testAgentNuclei_withTemplateIds_RunScan(
    scan_message: message.Message,
    nuclei_agent_with_template_ids: agent_nuclei.AgentNuclei,
    mocker: plugin.MockerFixture,
) -> None:
    """Tests running the agent when template_ids are provided."""
    run_command_mock = mocker.patch("subprocess.run", return_value=None)
    mocker.patch(
        "agent.agent_nuclei.AgentNuclei.report_vulnerability", return_value=None
    )

    nuclei_agent_with_template_ids.process(scan_message)

    run_command_args = run_command_mock.call_args_list
    command = " ".join(run_command_args[0].args[0])
    assert "/nuclei/nuclei" in command
    assert "-id" in command
    assert "cve-2021-1234" in command
    assert "cve-2021-5678" in command
    assert "-t" not in run_command_args[0].args[0]
    command_default = " ".join(run_command_args[1].args[0])
    assert "-id" not in command_default


@mock.patch("agent.agent_nuclei.OUTPUT_PATH", "./tests/result_nuclei.json")
def testAgentNuclei_withCustomTemplates_RunScan(
    scan_message: message.Message,
    nuclei_agent_with_custom_templates: agent_nuclei.AgentNuclei,
    mocker: plugin.MockerFixture,
    requests_mock: rq_mock.mocker.Mocker,
) -> None:
    """Tests running the agent when templates are provided."""
    run_command_mock = mocker.patch("subprocess.run", return_value=None)
    mocker.patch(
        "agent.agent_nuclei.AgentNuclei.report_vulnerability", return_value=None
    )
    requests_mock.get("https://template1.yaml", json={})
    requests_mock.get("https://template2.yaml", json={})

    nuclei_agent_with_custom_templates.process(scan_message)

    run_command_args = run_command_mock.call_args_list
    command = " ".join(run_command_args[0].args[0])
    assert "/nuclei/nuclei" in command
    assert "-u" in command
    assert "209.235.136.112:443" in command
    assert "-j" in command
    assert "-irr" in command
    assert "-silent" in command
    assert "-o" in command
    assert "./tests/result_nuclei.json" in command
    assert "-t" in command
    assert "template1.yaml" in command
    assert "-t" in command
    assert "template2.yaml" in command


def testPrepareTargets_whenIPv4AssetReachCIDRLimit_raiseValueError(
    scan_message_ipv4_with_mask8: message.Message,
    nuclei_agent: agent_nuclei.AgentNuclei,
) -> None:
    with pytest.raises(ValueError, match="Subnet mask below 16 is not supported."):
        nuclei_agent.prepare_targets(scan_message_ipv4_with_mask8)


def testPrepareTargets_whenIPv4AssetDoesNotReachCIDRLimit_doesNotRaiseValueError(
    scan_message_network_range: message.Message,
    nuclei_agent: agent_nuclei.AgentNuclei,
) -> None:
    nuclei_agent.prepare_targets(scan_message_network_range)


def testPrepareTargets_whenIPv6AssetReachCIDRLimit_raiseValueError(
    scan_message_ipv6_with_mask64: message.Message,
    nuclei_agent: agent_nuclei.AgentNuclei,
) -> None:
    with pytest.raises(ValueError, match="Subnet mask below 112 is not supported."):
        nuclei_agent.prepare_targets(scan_message_ipv6_with_mask64)


def testPrepareTargets_whenIPv6AssetDoesNotReachCIDRLimit_doesNotRaiseValueError(
    scan_message_ipv6_with_mask112: message.Message,
    nuclei_agent: agent_nuclei.AgentNuclei,
) -> None:
    nuclei_agent.prepare_targets(scan_message_ipv6_with_mask112)


@mock.patch("agent.agent_nuclei.OUTPUT_PATH", "./tests/result_nuclei.json")
def testAgentNuclei_whenProxyIsProvided_shouldCallWithProxyArg(
    scan_message: message.Message,
    nuclei_agent_with_proxy: agent_nuclei.AgentNuclei,
    mocker: plugin.MockerFixture,
    requests_mock: rq_mock.mocker.Mocker,
) -> None:
    """Tests running the agent when proxy is provided."""
    run_command_mock = mocker.patch("subprocess.run", return_value=None)
    mocker.patch(
        "agent.agent_nuclei.AgentNuclei.report_vulnerability", return_value=None
    )
    requests_mock.get("https://template1.yaml", json={})
    requests_mock.get("https://template2.yaml", json={})

    nuclei_agent_with_proxy.process(scan_message)

    run_command_args = run_command_mock.call_args_list
    command = " ".join(run_command_args[0].args[0])
    assert "/nuclei/nuclei" in command
    assert "-proxy" in command
    assert "https://proxy.co" in command


@mock.patch("agent.agent_nuclei.OUTPUT_PATH", "./tests/result_nuclei_long.json")
def testAgentNuclei_whenDescriptionIsLong_shouldNotTruncate(
    scan_message_link_with_basic_credential: message.Message,
    nuclei_agent_no_url_scope: agent_nuclei.AgentNuclei,
    mocker: plugin.MockerFixture,
    agent_mock: list[message.Message],
) -> None:
    """Ensure that AgentNuclei runs the nuclei command with the basic Auth header when basic credentials are given."""
    mocker.patch("subprocess.run", return_value=None)

    nuclei_agent_no_url_scope.process(scan_message_link_with_basic_credential)

    assert "v3.report.vulnerability" in [a.selector for a in agent_mock]
    assert (
        agent_mock[0].data["description"]
        == "The SSH transport protocol with certain OpenSSH extensions, found in OpenSSH before 9.6 and other products, allows remote attackers to bypass integrity checks such that some packets are omitted (from the extension negotiation message), and a client and server may consequently end up with a connection for which some security features have been downgraded or disabled, aka a Terrapin attack. This occurs because the SSH Binary Packet Protocol (BPP), implemented by these extensions, mishandles the handshake phase and mishandles use of sequence numbers. For example, there is an effective attack against SSH's use of ChaCha20-Poly1305 (and CBC with Encrypt-then-MAC). The bypass occurs in chacha20-poly1305@openssh.com and (if CBC is used) the -etm@openssh.com MAC algorithms. This also affects Maverick Synergy Java SSH API before 3.1.0-SNAPSHOT, Dropbear through 2022.83, Ssh before 5.1.1 in Erlang/OTP, PuTTY before 0.80, AsyncSSH before 2.14.2, golang.org/x/crypto before 0.17.0, libssh before 0.10.6, libssh2 through 1.11.0, Thorn Tech SFTP Gateway before 3.4.6, Tera Term before 5.1, Paramiko before 3.4.0, jsch before 0.2.15, SFTPGo before 2.5.6, Netgate pfSense Plus through 23.09.1, Netgate pfSense CE through 2.7.2, HPN-SSH through 18.2.0, ProFTPD before 1.3.8b (and before 1.3.9rc2), ORYX CycloneSSH before 2.3.4, NetSarang XShell 7 before Build 0144, CrushFTP before 10.6.0, ConnectBot SSH library before 2.2.22, Apache MINA sshd through 2.11.0, sshj through 0.37.0, TinySSH through 20230101, trilead-ssh2 6401, LANCOM LCOS and LANconfig, FileZilla before 3.66.4, Nova before 11.8, PKIX-SSH before 14.4, SecureCRT before 9.4.3, Transmit5 before 5.10.4, Win32-OpenSSH before 9.5.0.0p1-Beta, WinSCP before 6.2.2, Bitvise SSH Server before 9.32, Bitvise SSH Client before 9.33, KiTTY through 0.76.1.13, the net-ssh gem 7.2.0 for Ruby, the mscdex ssh2 module before 1.15.0 for Node.js, the thrussh library before 0.35.1 for Rust, and the Russh crate before 0.40.2 for Rust.\n"
    )


@mock.patch("agent.agent_nuclei.OUTPUT_PATH", "./tests/invalid_nuclei_result.json")
def testAgentNuclei_whenResultIsInvalidJson_agentShouldHandleExceptionAndDoNotRaise(
    scan_message: message.Message,
    nuclei_agent_no_url_scope: agent_nuclei.AgentNuclei,
    mocker: plugin.MockerFixture,
    agent_mock: list[message.Message],
) -> None:
    """Ensure the agent handles `json.decoder.JSONDecodeError` exceptions."""
    mocker.patch("subprocess.run", return_value=None)

    nuclei_agent_no_url_scope.process(scan_message)

    assert len(agent_mock) == 0


@mock.patch(
    "agent.agent_nuclei.OUTPUT_PATH", "./tests/result_nuclei_form_detection_fp.json"
)
def testAgentNuclei_whenFormDetectionMatchesGenericPage_shouldNotReport(
    scan_message: message.Message,
    nuclei_agent_no_url_scope: agent_nuclei.AgentNuclei,
    mocker: plugin.MockerFixture,
) -> None:
    """The upstream `form-detection` template reports any page whose body contains an HTML form,
    including third-party pages reached through redirects, so the finding is a known false
    positive and must not be reported."""
    mocker.patch("subprocess.run", return_value=None)
    mock_report_vulnerability = mocker.patch(
        "agent.agent_nuclei.AgentNuclei.report_vulnerability", return_value=None
    )

    nuclei_agent_no_url_scope.process(scan_message)

    mock_report_vulnerability.assert_not_called()


@mock.patch(
    "agent.agent_nuclei.OUTPUT_PATH",
    "./tests/result_nuclei_addeventlistener_fp.json",
)
def testAgentNuclei_whenAddeventlistenerDetectMatchesGenericJs_shouldNotReport(
    scan_message: message.Message,
    nuclei_agent_no_url_scope: agent_nuclei.AgentNuclei,
    mocker: plugin.MockerFixture,
) -> None:
    """The upstream `addeventlistener-detect` template reports any JavaScript whose body contains an
    `addEventListener(...)` call, a construct used by essentially all JS, with no DOM sink, tainted
    source or attacker-controlled message handler, so the finding is a known false positive and must
    not be reported."""
    mocker.patch("subprocess.run", return_value=None)
    mock_report_vulnerability = mocker.patch(
        "agent.agent_nuclei.AgentNuclei.report_vulnerability", return_value=None
    )

    nuclei_agent_no_url_scope.process(scan_message)

    mock_report_vulnerability.assert_not_called()


@mock.patch(
    "agent.agent_nuclei.OUTPUT_PATH",
    "./tests/result_nuclei_apple_app_site_association_fp.json",
)
def testAgentNuclei_whenAppleAppSiteAssociationTemplateMatches_shouldNotReport(
    scan_message: message.Message,
    nuclei_agent_no_url_scope: agent_nuclei.AgentNuclei,
    mocker: plugin.MockerFixture,
) -> None:
    """The upstream `apple-app-site-association` template reports any host that serves a valid
    Apple App Site Association file, including third-party hosts reached during the scan. The
    file is public by design and lists public app IDs and deep-link paths, so the finding is a
    false positive and must not be reported."""
    mocker.patch("subprocess.run", return_value=None)
    mock_report_vulnerability = mocker.patch(
        "agent.agent_nuclei.AgentNuclei.report_vulnerability", return_value=None
    )

    nuclei_agent_no_url_scope.process(scan_message)

    mock_report_vulnerability.assert_not_called()


@mock.patch(
    "agent.agent_nuclei.OUTPUT_PATH",
    "./tests/result_nuclei_assetlinks_detect_fp.json",
)
def testAgentNuclei_whenAssetlinksDetectTemplateMatches_shouldNotReport(
    scan_message: message.Message,
    nuclei_agent_no_url_scope: agent_nuclei.AgentNuclei,
    mocker: plugin.MockerFixture,
) -> None:
    """The upstream `assetlinks-detect` template reports any host that serves a valid Android
    Digital Asset Links file, including third-party hosts reached during the scan. The file is
    public by design and lists public package names and signing-certificate fingerprints, so the
    finding is a false positive and must not be reported."""
    mocker.patch("subprocess.run", return_value=None)
    mock_report_vulnerability = mocker.patch(
        "agent.agent_nuclei.AgentNuclei.report_vulnerability", return_value=None
    )

    nuclei_agent_no_url_scope.process(scan_message)

    mock_report_vulnerability.assert_not_called()


@mock.patch(
    "agent.agent_nuclei.OUTPUT_PATH",
    "./tests/result_nuclei_fastly_debug_headers_fp.json",
)
def testAgentNuclei_whenFastlyDebugHeadersTemplateMatches_shouldNotReport(
    scan_message: message.Message,
    nuclei_agent_no_url_scope: agent_nuclei.AgentNuclei,
    mocker: plugin.MockerFixture,
) -> None:
    """The upstream `fastly-debug-headers` template reports Fastly-Debug-* response headers that
    Fastly returns only when the template itself sends `Fastly-Debug: 1`. Those headers are
    documented opt-in debug metadata (cache path, TTL, content digest, cache node identity), not a
    secret, so the finding is a false positive and must not be reported."""
    mocker.patch("subprocess.run", return_value=None)
    mock_report_vulnerability = mocker.patch(
        "agent.agent_nuclei.AgentNuclei.report_vulnerability", return_value=None
    )

    nuclei_agent_no_url_scope.process(scan_message)

    mock_report_vulnerability.assert_not_called()


@mock.patch(
    "agent.agent_nuclei.OUTPUT_PATH", "./tests/result_nuclei_aws_detect_fp.json"
)
def testAgentNuclei_whenAwsDetectTemplateMatches_shouldNotReport(
    scan_message: message.Message,
    nuclei_agent_no_url_scope: agent_nuclei.AgentNuclei,
    mocker: plugin.MockerFixture,
) -> None:
    """The upstream `aws-detect` template only fingerprints AWS usage from AWS response headers
    (here CloudFront headers on a 400 response). That is infrastructure recon, not a CWE-200
    information exposure, so the finding is a false positive and must not be reported."""
    mocker.patch("subprocess.run", return_value=None)
    mock_report_vulnerability = mocker.patch(
        "agent.agent_nuclei.AgentNuclei.report_vulnerability", return_value=None
    )

    nuclei_agent_no_url_scope.process(scan_message)

    mock_report_vulnerability.assert_not_called()


@mock.patch(
    "agent.agent_nuclei.OUTPUT_PATH",
    "./tests/result_nuclei_ptr_fingerprint_fp.json",
)
def testAgentNuclei_whenPtrFingerprintTemplateMatches_shouldNotReport(
    scan_message: message.Message,
    nuclei_agent_no_url_scope: agent_nuclei.AgentNuclei,
    mocker: plugin.MockerFixture,
) -> None:
    """The upstream `ptr-fingerprint` template reports any reverse-DNS PTR record (here a shared
    CloudFront hostname). A PTR record is passive DNS discovery, not a vulnerability, so the
    finding is a false positive and must not be reported."""
    mocker.patch("subprocess.run", return_value=None)
    mock_report_vulnerability = mocker.patch(
        "agent.agent_nuclei.AgentNuclei.report_vulnerability", return_value=None
    )

    nuclei_agent_no_url_scope.process(scan_message)

    mock_report_vulnerability.assert_not_called()


@mock.patch(
    "agent.agent_nuclei.OUTPUT_PATH", "./tests/result_nuclei_ssl_issuer_fp.json"
)
def testAgentNuclei_whenSslIssuerTemplateMatches_shouldNotReport(
    scan_message: message.Message,
    nuclei_agent_no_url_scope: agent_nuclei.AgentNuclei,
    mocker: plugin.MockerFixture,
) -> None:
    """The upstream `ssl-issuer` template only extracts the TLS certificate issuer organisation
    (here Let's Encrypt). That is passive certificate observation, not a vulnerability, so the
    finding is a false positive and must not be reported."""
    mocker.patch("subprocess.run", return_value=None)
    mock_report_vulnerability = mocker.patch(
        "agent.agent_nuclei.AgentNuclei.report_vulnerability", return_value=None
    )

    nuclei_agent_no_url_scope.process(scan_message)

    mock_report_vulnerability.assert_not_called()


@mock.patch(
    "agent.agent_nuclei.OUTPUT_PATH",
    "./tests/result_nuclei_aaaa_fingerprint_fp.json",
)
def testAgentNuclei_whenAaaaFingerprintTemplateMatches_shouldNotReport(
    scan_message: message.Message,
    nuclei_agent_no_url_scope: agent_nuclei.AgentNuclei,
    mocker: plugin.MockerFixture,
) -> None:
    """The upstream `aaaa-fingerprint` template reports any IPv6 AAAA DNS record. The presence of
    an AAAA record is a benign DNS observation, not a vulnerability, so the finding is a false
    positive and must not be reported."""
    mocker.patch("subprocess.run", return_value=None)
    mock_report_vulnerability = mocker.patch(
        "agent.agent_nuclei.AgentNuclei.report_vulnerability", return_value=None
    )

    nuclei_agent_no_url_scope.process(scan_message)

    mock_report_vulnerability.assert_not_called()


@mock.patch(
    "agent.agent_nuclei.OUTPUT_PATH",
    "./tests/result_nuclei_txt_fingerprint_fp.json",
)
def testAgentNuclei_whenTxtFingerprintTemplateMatches_shouldNotReport(
    scan_message: message.Message,
    nuclei_agent_no_url_scope: agent_nuclei.AgentNuclei,
    mocker: plugin.MockerFixture,
) -> None:
    """The upstream `txt-fingerprint` template reports any DNS TXT record and its values. A TXT
    record observed on a public third-party host is passive DNS discovery, not a vulnerability of
    the scanned application, so the finding is a false positive and must not be reported."""
    mocker.patch("subprocess.run", return_value=None)
    mock_report_vulnerability = mocker.patch(
        "agent.agent_nuclei.AgentNuclei.report_vulnerability", return_value=None
    )

    nuclei_agent_no_url_scope.process(scan_message)

    mock_report_vulnerability.assert_not_called()


@mock.patch(
    "agent.agent_nuclei.OUTPUT_PATH",
    "./tests/result_nuclei_dns_saas_service_detection_fp.json",
)
def testAgentNuclei_whenDnsSaasServiceDetectionTemplateMatches_shouldNotReport(
    scan_message: message.Message,
    nuclei_agent_no_url_scope: agent_nuclei.AgentNuclei,
    mocker: plugin.MockerFixture,
) -> None:
    """The upstream `dns-saas-service-detection` template reports any CNAME pointing to a SaaS or
    CDN provider. A CNAME record is informational DNS discovery, not a vulnerability, so the
    finding is a false positive and must not be reported."""
    mocker.patch("subprocess.run", return_value=None)
    mock_report_vulnerability = mocker.patch(
        "agent.agent_nuclei.AgentNuclei.report_vulnerability", return_value=None
    )

    nuclei_agent_no_url_scope.process(scan_message)

    mock_report_vulnerability.assert_not_called()


@mock.patch(
    "agent.agent_nuclei.OUTPUT_PATH",
    "./tests/result_nuclei_ssh_server_enumeration_fp.json",
)
def testAgentNuclei_whenSshServerEnumerationTemplateMatches_shouldNotReport(
    scan_message: message.Message,
    nuclei_agent_no_url_scope: agent_nuclei.AgentNuclei,
    mocker: plugin.MockerFixture,
) -> None:
    """The upstream `ssh-server-enumeration` template only extracts the SSH server version banner.
    Banner discovery is passive reconnaissance, not a vulnerability, so the finding is a false
    positive and must not be reported."""
    mocker.patch("subprocess.run", return_value=None)
    mock_report_vulnerability = mocker.patch(
        "agent.agent_nuclei.AgentNuclei.report_vulnerability", return_value=None
    )

    nuclei_agent_no_url_scope.process(scan_message)

    mock_report_vulnerability.assert_not_called()


@mock.patch(
    "agent.agent_nuclei.OUTPUT_PATH", "./tests/result_nuclei_ssl_dns_names_fp.json"
)
def testAgentNuclei_whenSslDnsNamesTemplateMatches_shouldNotReport(
    scan_message: message.Message,
    nuclei_agent_no_url_scope: agent_nuclei.AgentNuclei,
    mocker: plugin.MockerFixture,
) -> None:
    """The upstream `ssl-dns-names` template only extracts the TLS certificate Subject Alternative
    Names. That is passive certificate observation, not a vulnerability, so the finding is a
    false positive and must not be reported."""
    mocker.patch("subprocess.run", return_value=None)
    mock_report_vulnerability = mocker.patch(
        "agent.agent_nuclei.AgentNuclei.report_vulnerability", return_value=None
    )

    nuclei_agent_no_url_scope.process(scan_message)

    mock_report_vulnerability.assert_not_called()


@pytest.mark.parametrize(
    ("nuclei_data_dict", "expected"),
    [
        ({"template-id": "aws-detect", "matcher-name": "aws-cloudfront"}, True),
        ({"template-id": "aws-detect", "matcher-name": "aws-service"}, True),
        ({"template-id": "dns-saas-service-detection", "matcher-name": "wix"}, True),
        ({"template-id": "ptr-fingerprint"}, True),
        ({"template-id": "ssl-issuer", "extracted-results": ["Let's Encrypt"]}, True),
        ({"template-id": "aaaa-fingerprint"}, True),
        ({"template-id": "ssh-server-enumeration"}, True),
        ({"template-id": "ssl-dns-names"}, True),
        ({"template-id": "txt-fingerprint"}, True),
        ({"template-id": "some-other-template"}, False),
        ({"template-id": "aws-detect", "matcher-name": "some-other-matcher"}, True),
        ({"template-id": "dns-waf-detect", "matcher-name": "cloudflare"}, True),
        ({"template-id": "dns-waf-detect", "matcher-name": "other"}, False),
    ],
    ids=[
        "aws-detect-cloudfront",
        "aws-detect-service",
        "dns-saas-named-matcher",
        "ptr-fingerprint-unnamed",
        "ssl-issuer",
        "aaaa-fingerprint",
        "ssh-server-enumeration",
        "ssl-dns-names",
        "txt-fingerprint",
        "unrelated-template",
        "whole-template-any-matcher",
        "existing-pair-match",
        "existing-pair-other-matcher",
    ],
)
def testIsKnownFalsePositive_whenReconTemplatesOrPairsMatch_returnsExpected(
    nuclei_data_dict: dict[str, Any], expected: bool
) -> None:
    """Whole-template discovery/fingerprint suppressions cover every matcher of their template,
    existing (template-id, matcher-name) pairs still match only their own matcher, and an
    unrelated template remains reportable."""
    assert agent_nuclei._is_known_false_positive(nuclei_data_dict) is expected


@mock.patch(
    "agent.agent_nuclei.OUTPUT_PATH", "./tests/result_nuclei_google_client_id_fp.json"
)
def testAgentNuclei_whenGoogleClientIdTemplateMatches_shouldNotReport(
    scan_message: message.Message,
    nuclei_agent_no_url_scope: agent_nuclei.AgentNuclei,
    mocker: plugin.MockerFixture,
) -> None:
    """The upstream `google-client-id` template flags any Google OAuth client ID, a public
    identifier by design (it is sent to browsers in OAuth redirects and shipped in client-side
    code), so the finding is a false positive and must not be reported."""
    mocker.patch("subprocess.run", return_value=None)
    mock_report_vulnerability = mocker.patch(
        "agent.agent_nuclei.AgentNuclei.report_vulnerability", return_value=None
    )

    nuclei_agent_no_url_scope.process(scan_message)

    mock_report_vulnerability.assert_not_called()


@mock.patch(
    "agent.agent_nuclei.OUTPUT_PATH",
    "./tests/result_nuclei_unauthenticated_popup_upload_fp.json",
)
def testAgentNuclei_whenUnauthenticatedPopupUploadTemplateMatches_shouldNotReport(
    scan_message: message.Message,
    nuclei_agent_no_url_scope: agent_nuclei.AgentNuclei,
    mocker: plugin.MockerFixture,
) -> None:
    """The upstream `unauthenticated-popup-upload` template reports a 200 response from an upload
    popup page as an unauthenticated upload capability, without ever performing an upload or
    checking authentication. The presence of such a page (here an OutSystems RichWidgets popup)
    does not establish that files can be uploaded without a session, so the finding is a false
    positive and must not be reported."""
    mocker.patch("subprocess.run", return_value=None)
    mock_report_vulnerability = mocker.patch(
        "agent.agent_nuclei.AgentNuclei.report_vulnerability", return_value=None
    )

    nuclei_agent_no_url_scope.process(scan_message)

    mock_report_vulnerability.assert_not_called()


@mock.patch(
    "agent.agent_nuclei.OUTPUT_PATH",
    "./tests/result_nuclei_dns_waf_cloudflare_fp.json",
)
def testAgentNuclei_whenDnsWafDetectMatchesCloudflareNameservers_shouldNotReport(
    scan_message: message.Message,
    nuclei_agent_no_url_scope: agent_nuclei.AgentNuclei,
    mocker: plugin.MockerFixture,
) -> None:
    """The upstream `dns-waf-detect` template's `cloudflare` matcher reports a DNS WAF whenever
    the DNS answer carries a Cloudflare nameserver (`ns.cloudflare.com`), which only indicates
    ordinary authoritative DNS hosting, so the finding is a false positive and must not be
    reported."""
    mocker.patch("subprocess.run", return_value=None)
    mock_report_vulnerability = mocker.patch(
        "agent.agent_nuclei.AgentNuclei.report_vulnerability", return_value=None
    )

    nuclei_agent_no_url_scope.process(scan_message)

    mock_report_vulnerability.assert_not_called()


@mock.patch(
    "agent.agent_nuclei.OUTPUT_PATH", "./tests/result_nuclei_waf_detect_apache_fp.json"
)
def testAgentNuclei_whenWafDetectMatchesApacheGenericPage_shouldNotReport(
    scan_message: message.Message,
    nuclei_agent_no_url_scope: agent_nuclei.AgentNuclei,
    mocker: plugin.MockerFixture,
) -> None:
    """The upstream `waf-detect` template's `apachegeneric` matcher fires on generic Apache page
    content -- the word `apache`, a permission/not-found phrase, or a bare `<title>403 Forbidden
    </title>` -- which any Apache-hosted error page (here a Django CSRF rejection served by
    uvicorn) produces, with no WAF signature, so the finding is a false positive and must not be
    reported."""
    mocker.patch("subprocess.run", return_value=None)
    mock_report_vulnerability = mocker.patch(
        "agent.agent_nuclei.AgentNuclei.report_vulnerability", return_value=None
    )

    nuclei_agent_no_url_scope.process(scan_message)

    mock_report_vulnerability.assert_not_called()


@mock.patch(
    "agent.agent_nuclei.OUTPUT_PATH", "./tests/result_nuclei_cookie_deletion_fp.json"
)
def testAgentNuclei_whenCookieAttributeMatchesDeletionDirective_shouldNotReport(
    scan_message: message.Message,
    nuclei_agent_no_url_scope: agent_nuclei.AgentNuclei,
    mocker: plugin.MockerFixture,
) -> None:
    """The upstream `missing-cookie-samesite-strict` template treats an expired cookie-deletion
    directive (`session=deleted; Max-Age=0; expires=1970`) as an application session cookie, so
    the finding is a false positive and must not be reported."""
    mocker.patch("subprocess.run", return_value=None)
    mock_report_vulnerability = mocker.patch(
        "agent.agent_nuclei.AgentNuclei.report_vulnerability", return_value=None
    )

    nuclei_agent_no_url_scope.process(scan_message)

    mock_report_vulnerability.assert_not_called()


@mock.patch(
    "agent.agent_nuclei.OUTPUT_PATH",
    "./tests/result_nuclei_cookie_infrastructure_fp.json",
)
def testAgentNuclei_whenCookieAttributeMatchesInfrastructureCookie_shouldNotReport(
    scan_message: message.Message,
    nuclei_agent_no_url_scope: agent_nuclei.AgentNuclei,
    mocker: plugin.MockerFixture,
) -> None:
    """The upstream `cookies-without-secure` template flags Cloudflare's `__cf_bm` bot-management
    cookie as an application cookie gap, so the finding is a false positive and must not be
    reported."""
    mocker.patch("subprocess.run", return_value=None)
    mock_report_vulnerability = mocker.patch(
        "agent.agent_nuclei.AgentNuclei.report_vulnerability", return_value=None
    )

    nuclei_agent_no_url_scope.process(scan_message)

    mock_report_vulnerability.assert_not_called()


@mock.patch(
    "agent.agent_nuclei.OUTPUT_PATH", "./tests/result_nuclei_cookie_app_session.json"
)
def testAgentNuclei_whenCookieAttributeMatchesAppSessionCookie_shouldReport(
    scan_message: message.Message,
    nuclei_agent_no_url_scope: agent_nuclei.AgentNuclei,
    mocker: plugin.MockerFixture,
) -> None:
    """A genuine application session cookie missing the SameSite attribute must still be reported:
    the cookie-attribute suppression only covers infrastructure and deletion cookies."""
    mocker.patch("subprocess.run", return_value=None)
    mock_report_vulnerability = mocker.patch(
        "agent.agent_nuclei.AgentNuclei.report_vulnerability", return_value=None
    )

    nuclei_agent_no_url_scope.process(scan_message)

    mock_report_vulnerability.assert_called_once()


@mock.patch(
    "agent.agent_nuclei.OUTPUT_PATH",
    "./tests/result_nuclei_cookie_serverid_fp.json",
)
def testAgentNuclei_whenCookieAttributeMatchesServerIdRoutingCookie_shouldNotReport(
    scan_message: message.Message,
    nuclei_agent_no_url_scope: agent_nuclei.AgentNuclei,
    mocker: plugin.MockerFixture,
) -> None:
    """The upstream `cookies-without-secure` flow/javascript template flags the `SERVERID`
    load-balancer persistence/routing cookie as an application cookie gap, so the finding is a
    false positive and must not be reported."""
    mocker.patch("subprocess.run", return_value=None)
    mock_report_vulnerability = mocker.patch(
        "agent.agent_nuclei.AgentNuclei.report_vulnerability", return_value=None
    )

    nuclei_agent_no_url_scope.process(scan_message)

    mock_report_vulnerability.assert_not_called()


@mock.patch(
    "agent.agent_nuclei.OUTPUT_PATH",
    "./tests/result_nuclei_cookie_js_app_cookie.json",
)
def testAgentNuclei_whenCookieAttributeMatchesJavaScriptAppCookie_shouldReport(
    scan_message: message.Message,
    nuclei_agent_no_url_scope: agent_nuclei.AgentNuclei,
    mocker: plugin.MockerFixture,
) -> None:
    """A flow/javascript cookie finding that reports an application session cookie must still be
    reported: the suppression only covers infrastructure/routing cookies and deletion directives."""
    mocker.patch("subprocess.run", return_value=None)
    mock_report_vulnerability = mocker.patch(
        "agent.agent_nuclei.AgentNuclei.report_vulnerability", return_value=None
    )

    nuclei_agent_no_url_scope.process(scan_message)

    mock_report_vulnerability.assert_called_once()
    assert (
        "Cookies without Secure attribute"
        in mock_report_vulnerability.call_args.kwargs["entry"].title
    )


def testAgentNuclei_whenCookieAttributeMatchesMixedRoutingAndAppCookie_shouldReport(
    tmp_path: pathlib.Path,
    scan_message: message.Message,
    nuclei_agent_no_url_scope: agent_nuclei.AgentNuclei,
    mocker: plugin.MockerFixture,
) -> None:
    """A response missing Secure on both a routing cookie and an application cookie must still be
    reported: only responses whose cookies are all infrastructure/routing or deleted are
    suppressed."""
    event = json.loads(
        pathlib.Path("tests/result_nuclei_cookie_serverid_fp.json").read_text()
    )
    event["extracted-results"] = ["SERVERID", "sessionid"]
    event["response"] = "[SERVERID, sessionid]"
    output_path = tmp_path / "nuclei.json"
    output_path.write_text(json.dumps(event))
    mocker.patch("agent.agent_nuclei.OUTPUT_PATH", str(output_path))
    mocker.patch("subprocess.run", return_value=None)
    report = mocker.patch("agent.agent_nuclei.AgentNuclei.report_vulnerability")

    nuclei_agent_no_url_scope.process(scan_message)

    report.assert_called_once()
    assert "Cookies without Secure attribute" in report.call_args.kwargs["entry"].title


@mock.patch(
    "agent.agent_nuclei.OUTPUT_PATH",
    "./tests/result_nuclei_self_signed_ssl_bare_ip_fp.json",
)
def testAgentNuclei_whenSelfSignedSslMatchesBareIpTarget_shouldNotReport(
    scan_message: message.Message,
    nuclei_agent_no_url_scope: agent_nuclei.AgentNuclei,
    mocker: plugin.MockerFixture,
) -> None:
    """A bare-IP TLS handshake has no hostname to use as SNI, so a CDN/frontend presents its
    self-signed no-SNI fallback certificate. Such a self-signed SSL finding is an artifact of IP
    scanning, not the scanned service's real certificate, and must not be reported."""
    mocker.patch("subprocess.run", return_value=None)
    mock_report_vulnerability = mocker.patch(
        "agent.agent_nuclei.AgentNuclei.report_vulnerability", return_value=None
    )

    nuclei_agent_no_url_scope.process(scan_message)

    mock_report_vulnerability.assert_not_called()


@mock.patch(
    "agent.agent_nuclei.OUTPUT_PATH",
    "./tests/result_nuclei_self_signed_ssl_domain.json",
)
def testAgentNuclei_whenSelfSignedSslMatchesDomainTarget_shouldReport(
    scan_message: message.Message,
    nuclei_agent_no_url_scope: agent_nuclei.AgentNuclei,
    mocker: plugin.MockerFixture,
) -> None:
    """A domain target uses the hostname as SNI, so a self-signed certificate there is the
    service's real certificate and must still be reported: the self-signed SSL suppression only
    covers bare-IP no-SNI targets."""
    mocker.patch("subprocess.run", return_value=None)
    mock_report_vulnerability = mocker.patch(
        "agent.agent_nuclei.AgentNuclei.report_vulnerability", return_value=None
    )

    nuclei_agent_no_url_scope.process(scan_message)

    mock_report_vulnerability.assert_called_once()


@pytest.mark.parametrize(
    "matched_at,expected",
    [
        ("74.125.29.101:443", True),
        ("74.125.29.101", True),
        ("https://74.125.29.101:443", True),
        ("[2001:db8::1]:443", True),
        ("2001:db8::1", True),
        ("example.com:443", False),
        ("https://example.com", False),
        ("", False),
    ],
)
def testAgentNuclei_whenClassifyingMatchedHost_shouldDetectBareIp(
    matched_at: str,
    expected: bool,
) -> None:
    """The bare-IP detection drives the self-signed SSL suppression: an IP host is a no-SNI
    handshake, a domain host is not."""
    assert agent_nuclei._is_bare_ip_target(matched_at) is expected


@pytest.mark.parametrize(
    "cookie",
    [
        "session=active; Max-Age=01",
        "session=active; Max-Age=0.5",
        "session=max-age=0dark; Path=/",
        "session=; Path=/",
        "session=deleted; Path=/",
        "session=expires=1970; Path=/",
        "session=active; Expires=invalid-1970",
        "session=active; Max-Age=3600; Expires=Thu, 01 Jan 1970 00:00:00 GMT",
        "session=active; Max-Age=3600; Max-Age=invalid; Expires=Thu, 01 Jan 1970 00:00:00 GMT",
    ],
)
def testAgentNuclei_whenCookieHasNoDeletionExpiry_shouldReport(
    cookie: str,
    tmp_path: pathlib.Path,
    scan_message: message.Message,
    nuclei_agent_no_url_scope: agent_nuclei.AgentNuclei,
    mocker: plugin.MockerFixture,
) -> None:
    """Cookie contents do not delete cookies, and Max-Age overrides Expires."""
    event = json.loads(
        pathlib.Path("tests/result_nuclei_cookie_app_session.json").read_text()
    )
    event["response"] = f"HTTP/1.1 200 OK\r\nSet-Cookie: {cookie}\r\n\r\n"
    output_path = tmp_path / "nuclei.json"
    output_path.write_text(json.dumps(event))
    mocker.patch("agent.agent_nuclei.OUTPUT_PATH", str(output_path))
    mocker.patch("subprocess.run", return_value=None)
    report = mocker.patch("agent.agent_nuclei.AgentNuclei.report_vulnerability")

    nuclei_agent_no_url_scope.process(scan_message)

    report.assert_called_once()
    assert "Missing Cookie SameSite Strict" in report.call_args.kwargs["entry"].title


def testAgentNuclei_whenBodyContainsDeletionHeader_shouldReport(
    tmp_path: pathlib.Path,
    scan_message: message.Message,
    nuclei_agent_no_url_scope: agent_nuclei.AgentNuclei,
    mocker: plugin.MockerFixture,
) -> None:
    """Text in an HTML response body cannot prove a cookie finding is spurious."""
    event = json.loads(
        pathlib.Path("tests/result_nuclei_cookie_app_session.json").read_text()
    )
    event["response"] = (
        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nSet-Cookie: session=deleted; Max-Age=0"
    )
    output_path = tmp_path / "nuclei.json"
    output_path.write_text(json.dumps(event))
    mocker.patch("agent.agent_nuclei.OUTPUT_PATH", str(output_path))
    mocker.patch("subprocess.run", return_value=None)
    report = mocker.patch("agent.agent_nuclei.AgentNuclei.report_vulnerability")

    nuclei_agent_no_url_scope.process(scan_message)

    report.assert_called_once()
    assert "Missing Cookie SameSite Strict" in report.call_args.kwargs["entry"].title


def testPrepareTargets_whenMessageIsDomainName_shouldReturnDomainName(
    scan_message_ipv4_with_port: message.Message,
    nuclei_agent: agent_nuclei.AgentNuclei,
) -> None:
    assert nuclei_agent.prepare_targets(scan_message_ipv4_with_port) == [
        "192.168.0.1:8080"
    ]


def testPrepareTargets_whenMessageIsIpv6WithPort_shouldBracketHost(
    scan_message_ipv6_with_mask112: message.Message,
    nuclei_agent: agent_nuclei.AgentNuclei,
) -> None:
    """IPv6 hosts are wrapped in brackets before the port is appended."""
    scan_message_ipv6_with_mask112.data["mask"] = "128"
    scan_message_ipv6_with_mask112.data["port"] = 443

    targets = nuclei_agent.prepare_targets(scan_message_ipv6_with_mask112)

    assert targets == ["[2001:db8:3333:4444:5555:6666:7777:8888]:443"]


@pytest.mark.parametrize("is_mask_set", [True, False])
def testNucleiAgent_whenAnIpReceivedWithDifferentPort_shouldScanBothPorts(
    scan_message_ipv4_with_port: message.Message,
    nuclei_agent: agent_nuclei.AgentNuclei,
    mocker: plugin.MockerFixture,
    is_mask_set: bool,
) -> None:
    prepare_targets_mock = mocker.patch(
        "agent.agent_nuclei.AgentNuclei.prepare_targets", return_value=[]
    )
    if is_mask_set is False:
        scan_message_ipv4_with_port.data.pop("mask")
    nuclei_agent.process(scan_message_ipv4_with_port)
    scan_message_ipv4_with_port.data["port"] = 8081

    nuclei_agent.process(scan_message_ipv4_with_port)

    assert prepare_targets_mock.call_count == 2


@pytest.mark.parametrize("is_mask_set", [True, False])
def testNucleiAgent_whenAnIpReceivedWithSamePort_shouldScanOnce(
    scan_message_ipv4_with_port: message.Message,
    nuclei_agent: agent_nuclei.AgentNuclei,
    mocker: plugin.MockerFixture,
    is_mask_set: bool,
) -> None:
    if is_mask_set is False:
        scan_message_ipv4_with_port.data.pop("mask")
    prepare_targets_mock = mocker.patch(
        "agent.agent_nuclei.AgentNuclei.prepare_targets", return_value=[]
    )
    nuclei_agent.process(scan_message_ipv4_with_port)
    scan_message_ipv4_with_port.data["port"] = 8080

    nuclei_agent.process(scan_message_ipv4_with_port)

    assert prepare_targets_mock.call_count == 1


@pytest.mark.parametrize(
    "first_message, second_message",
    [
        (
            message.Message.from_data(
                "v3.asset.ip.v4",
                data={"host": "35.219.12.68", "mask": "32", "version": 4},
            ),
            message.Message.from_data(
                "v3.asset.ip.v4.port.service",
                data={
                    "host": "35.219.12.68",
                    "port": 443,
                    "protocol": "tcp",
                    "service": "https",
                    "version": 4,
                },
            ),
        ),
        (
            message.Message.from_data(
                "v3.asset.ip.v4.port.service",
                data={
                    "host": "35.219.12.68",
                    "port": 443,
                    "protocol": "tcp",
                    "service": "https",
                    "version": 4,
                },
            ),
            message.Message.from_data(
                "v3.asset.ip.v4",
                data={"host": "35.219.12.68", "mask": "32", "version": 4},
            ),
        ),
        (
            message.Message.from_data(
                "v3.asset.ip.v6",
                data={"host": "2001:db8::1", "mask": "128", "version": 6},
            ),
            message.Message.from_data(
                "v3.asset.ip.v6.port.service",
                data={
                    "host": "2001:db8::1",
                    "port": 443,
                    "protocol": "tcp",
                    "service": "https",
                    "version": 6,
                },
            ),
        ),
    ],
)
def testNucleiAgent_whenSameIpAndPortReceivedAsNetworkAndService_shouldScanOnce(
    first_message: message.Message,
    second_message: message.Message,
    nuclei_agent: agent_nuclei.AgentNuclei,
    mocker: plugin.MockerFixture,
) -> None:
    prepare_targets_mock = mocker.patch(
        "agent.agent_nuclei.AgentNuclei.prepare_targets", return_value=[]
    )
    nuclei_agent.process(first_message)

    nuclei_agent.process(second_message)

    assert prepare_targets_mock.call_count == 1


def testNucleiAgent_whenDomainAndIpServiceReceivedOnSamePort_shouldScanBoth(
    scan_message_domain: message.Message,
    nuclei_agent: agent_nuclei.AgentNuclei,
    mocker: plugin.MockerFixture,
) -> None:
    prepare_targets_mock = mocker.patch(
        "agent.agent_nuclei.AgentNuclei.prepare_targets", return_value=[]
    )
    service_message = message.Message.from_data(
        "v3.asset.ip.v4.port.service",
        data={
            "host": "35.219.12.68",
            "port": 443,
            "protocol": "tcp",
            "service": "https",
            "version": 4,
        },
    )
    nuclei_agent.process(scan_message_domain)

    nuclei_agent.process(service_message)

    assert prepare_targets_mock.call_count == 2


def testPrepareTargets_whenMessageIsApiSchema_shouldReturnEndpointUrl(
    scan_message_api_schema: message.Message,
    nuclei_agent_no_url_scope: agent_nuclei.AgentNuclei,
) -> None:
    """Test that api_schema messages with endpoint_url are correctly prepared as targets."""
    targets = nuclei_agent_no_url_scope.prepare_targets(scan_message_api_schema)

    assert targets == ["https://api.example.com/v1/users"]


def testPrepareTargets_whenMessageIsApiSchemaWithPort_shouldReturnEndpointUrlWithPort(
    scan_message_api_schema_with_port: message.Message,
    nuclei_agent_no_url_scope: agent_nuclei.AgentNuclei,
) -> None:
    """Test that api_schema messages with endpoint_url containing port are correctly prepared."""
    targets = nuclei_agent_no_url_scope.prepare_targets(
        scan_message_api_schema_with_port
    )

    assert targets == ["https://api.example.com:8443/v1/users"]


def testPrepareTargets_whenMessageIsApiSchemaHttp_shouldReturnHttpEndpointUrl(
    scan_message_api_schema_http: message.Message,
    nuclei_agent_no_url_scope: agent_nuclei.AgentNuclei,
) -> None:
    """Test that api_schema messages with http protocol are correctly prepared."""
    targets = nuclei_agent_no_url_scope.prepare_targets(scan_message_api_schema_http)

    assert targets == ["http://api.example.com/v1/data"]


@mock.patch("agent.agent_nuclei.OUTPUT_PATH", "./tests/result_nuclei.json")
def testAgentNuclei_whenApiSchemaMessageReceived_shouldRunScan(
    scan_message_api_schema: message.Message,
    nuclei_agent_no_url_scope: agent_nuclei.AgentNuclei,
    mocker: plugin.MockerFixture,
) -> None:
    """Test that the agent processes api_schema messages and runs nuclei scan."""
    mocker.patch("subprocess.run", return_value=None)
    mock_report_vulnerability = mocker.patch(
        "agent.agent_nuclei.AgentNuclei.report_vulnerability", return_value=None
    )

    nuclei_agent_no_url_scope.process(scan_message_api_schema)

    mock_report_vulnerability.assert_called_once()
    assert (
        mock_report_vulnerability.call_args.kwargs["entry"].cvss_v3_vector
        == "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N"
    )


def testNucleiAgent_whenSameApiSchemaReceivedTwice_shouldScanOnce(
    scan_message_api_schema: message.Message,
    nuclei_agent_no_url_scope: agent_nuclei.AgentNuclei,
    mocker: plugin.MockerFixture,
) -> None:
    """Test that duplicate api_schema messages are only processed once."""
    prepare_targets_mock = mocker.patch(
        "agent.agent_nuclei.AgentNuclei.prepare_targets", return_value=[]
    )

    nuclei_agent_no_url_scope.process(scan_message_api_schema)
    nuclei_agent_no_url_scope.process(scan_message_api_schema)

    assert prepare_targets_mock.call_count == 1


def testNucleiAgent_whenDifferentApiSchemaEndpoints_shouldScanBoth(
    scan_message_api_schema: message.Message,
    scan_message_api_schema_http: message.Message,
    nuclei_agent_no_url_scope: agent_nuclei.AgentNuclei,
    mocker: plugin.MockerFixture,
) -> None:
    """Test that different api_schema endpoints are both scanned."""
    prepare_targets_mock = mocker.patch(
        "agent.agent_nuclei.AgentNuclei.prepare_targets", return_value=[]
    )

    nuclei_agent_no_url_scope.process(scan_message_api_schema)
    nuclei_agent_no_url_scope.process(scan_message_api_schema_http)

    assert prepare_targets_mock.call_count == 2


@mock.patch("agent.agent_nuclei.OUTPUT_PATH", "./tests/result_nuclei.json")
def testAgentNuclei_whenScanning_passesErrorTimeoutAndRetryFlagsToNuclei(
    scan_message_domain: message.Message,
    nuclei_agent: agent_nuclei.AgentNuclei,
    mocker: plugin.MockerFixture,
) -> None:
    run_command_mock = mocker.patch("subprocess.run", return_value=None)

    nuclei_agent.process(scan_message_domain)

    command = run_command_mock.call_args_list[0].args[0]
    assert command[command.index("-max-host-error") + 1] == "10"
    assert command[command.index("-timeout") + 1] == "7"
    assert command[command.index("-retries") + 1] == "1"


@mock.patch("agent.agent_nuclei.OUTPUT_PATH", "./tests/result_nuclei.json")
def testAgentNuclei_whenTargetIsUnreachable_skipsTheScan(
    scan_message_domain: message.Message,
    nuclei_agent: agent_nuclei.AgentNuclei,
    mocker: plugin.MockerFixture,
) -> None:
    mocker.patch("agent.helpers.is_target_reachable", return_value=False)
    run_command_mock = mocker.patch("subprocess.run", return_value=None)

    nuclei_agent.process(scan_message_domain)

    run_command_mock.assert_not_called()


@mock.patch("agent.agent_nuclei.OUTPUT_PATH", "./tests/result_nuclei.json")
def testAgentNuclei_whenSkippingUnreachableTargetsIsDisabled_scansTheTarget(
    scan_message_domain: message.Message,
    nuclei_agent: agent_nuclei.AgentNuclei,
    mocker: plugin.MockerFixture,
) -> None:
    mocker.patch("agent.helpers.is_target_reachable", return_value=False)
    run_command_mock = mocker.patch("subprocess.run", return_value=None)
    nuclei_agent._skip_unreachable_targets = False

    nuclei_agent.process(scan_message_domain)

    run_command_mock.assert_called()


@mock.patch("agent.agent_nuclei.OUTPUT_PATH", "./tests/result_nuclei.json")
def testAgentNuclei_whenProxyIsSet_doesNotProbeTheTargets(
    scan_message_domain: message.Message,
    nuclei_agent: agent_nuclei.AgentNuclei,
    mocker: plugin.MockerFixture,
) -> None:
    probe_mock = mocker.patch("agent.helpers.is_target_reachable", return_value=False)
    run_command_mock = mocker.patch("subprocess.run", return_value=None)
    nuclei_agent._proxy = "http://proxy.local:3128"

    nuclei_agent.process(scan_message_domain)

    probe_mock.assert_not_called()
    run_command_mock.assert_called()


TEMPLATE_1_URL = "https://raw.githubusercontent.com/Ostorlab/main/templates/CVE1.yaml"
TEMPLATE_2_URL = "https://raw.githubusercontent.com/Ostorlab/main/templates/CVE2.yaml"


@mock.patch("agent.agent_nuclei.OUTPUT_PATH", "./tests/result_nuclei.json")
def testAgentNuclei_whenSeveralTargetsScanned_downloadsTemplatesOnce(
    requests_mock: rq_mock.mocker.Mocker,
    nuclei_agent_args: agent_nuclei.AgentNuclei,
    mocker: plugin.MockerFixture,
) -> None:
    run_command_mock = mocker.patch("subprocess.run", return_value=None)
    mocker.patch("os.path.exists", return_value=True)
    template_1 = requests_mock.get(TEMPLATE_1_URL, content=b"test1")
    template_2 = requests_mock.get(TEMPLATE_2_URL, content=b"test2")
    first_target = message.Message.from_data(
        "v3.asset.domain_name", data={"name": "first.example.com"}
    )
    second_target = message.Message.from_data(
        "v3.asset.domain_name", data={"name": "second.example.com"}
    )

    nuclei_agent_args.process(first_target)
    nuclei_agent_args.process(second_target)

    assert template_1.call_count == 1
    assert template_2.call_count == 1
    commands = [" ".join(c.args[0]) for c in run_command_mock.call_args_list]
    assert any("first.example.com" in c and "CVE2.yaml" in c for c in commands)
    assert any("second.example.com" in c and "CVE2.yaml" in c for c in commands)


@mock.patch("agent.agent_nuclei.OUTPUT_PATH", "./tests/result_nuclei.json")
def testAgentNuclei_whenTemplateDownloadFailsOnce_retriesItBeforeScanningTheSameTarget(
    requests_mock: rq_mock.mocker.Mocker,
    scan_message_domain: message.Message,
    nuclei_agent_args: agent_nuclei.AgentNuclei,
    mocker: plugin.MockerFixture,
) -> None:
    sleep_mock = mocker.patch("agent.agent_nuclei.time.sleep")
    run_command_mock = mocker.patch("subprocess.run", return_value=None)
    mocker.patch("os.path.exists", return_value=True)
    requests_mock.get(TEMPLATE_1_URL, content=b"test1")
    template_2 = requests_mock.get(
        TEMPLATE_2_URL,
        [{"status_code": 503}, {"status_code": 200, "content": b"test2"}],
    )

    nuclei_agent_args.process(scan_message_domain)

    assert template_2.call_count == 2
    sleep_mock.assert_called_once_with(agent_nuclei.TEMPLATE_DOWNLOAD_BACKOFF_SECONDS)
    custom_template_commands = [
        " ".join(c.args[0])
        for c in run_command_mock.call_args_list
        if "-t" in c.args[0]
    ]
    assert len(custom_template_commands) == 1
    assert "CVE1.yaml" in custom_template_commands[0]
    assert "CVE2.yaml" in custom_template_commands[0]


@mock.patch("agent.agent_nuclei.OUTPUT_PATH", "./tests/result_nuclei.json")
def testAgentNuclei_whenTemplateDownloadKeepsFailing_givesUpAfterBoundedRetriesAndTriesAgainOnNextTarget(
    requests_mock: rq_mock.mocker.Mocker,
    nuclei_agent_args: agent_nuclei.AgentNuclei,
    mocker: plugin.MockerFixture,
) -> None:
    mocker.patch("agent.agent_nuclei.time.sleep")
    run_command_mock = mocker.patch("subprocess.run", return_value=None)
    mocker.patch("os.path.exists", return_value=True)
    requests_mock.get(TEMPLATE_1_URL, content=b"test1")
    template_2 = requests_mock.get(TEMPLATE_2_URL, status_code=503)
    first_target = message.Message.from_data(
        "v3.asset.domain_name", data={"name": "first.example.com"}
    )
    second_target = message.Message.from_data(
        "v3.asset.domain_name", data={"name": "second.example.com"}
    )

    nuclei_agent_args.process(first_target)

    attempts_per_target = agent_nuclei.TEMPLATE_DOWNLOAD_RETRIES + 1
    assert template_2.call_count == attempts_per_target
    custom_template_commands = [
        " ".join(c.args[0])
        for c in run_command_mock.call_args_list
        if "-t" in c.args[0]
    ]
    assert len(custom_template_commands) == 1
    assert "CVE1.yaml" in custom_template_commands[0]
    assert "CVE2.yaml" not in custom_template_commands[0]

    nuclei_agent_args.process(second_target)

    assert template_2.call_count == 2 * attempts_per_target


@mock.patch("agent.agent_nuclei.OUTPUT_PATH", "./tests/result_nuclei.json")
def testAgentNuclei_whenAllTemplateDownloadsFail_doesNotRunCustomTemplates(
    requests_mock: rq_mock.mocker.Mocker,
    scan_message_domain: message.Message,
    nuclei_agent_args: agent_nuclei.AgentNuclei,
    mocker: plugin.MockerFixture,
) -> None:
    mocker.patch("agent.agent_nuclei.time.sleep")
    run_command_mock = mocker.patch("subprocess.run", return_value=None)
    requests_mock.get(TEMPLATE_1_URL, status_code=404)
    requests_mock.get(TEMPLATE_2_URL, status_code=404)

    nuclei_agent_args.process(scan_message_domain)

    assert all("-t" not in c.args[0] for c in run_command_mock.call_args_list)


@mock.patch(
    "agent.agent_nuclei.OUTPUT_PATH", "./tests/result_nuclei_node2shell_brotli_fp.json"
)
def testAgentNuclei_whenNode2ShellBrotliTemplateMatches_shouldNotReport(
    scan_message: message.Message,
    nuclei_agent_no_url_scope: agent_nuclei.AgentNuclei,
    mocker: plugin.MockerFixture,
) -> None:
    """The upstream `CVE-2026-111497` template infers a Brotli decoder from response differences
    between control requests, which a host that never reads the request body also produces, so
    the finding is a known false positive and must not be reported."""
    mocker.patch("subprocess.run", return_value=None)
    mock_report_vulnerability = mocker.patch(
        "agent.agent_nuclei.AgentNuclei.report_vulnerability", return_value=None
    )

    nuclei_agent_no_url_scope.process(scan_message)

    assert mock_report_vulnerability.called is False


@mock.patch(
    "agent.agent_nuclei.OUTPUT_PATH",
    "./tests/result_nuclei_cve_2026_105519_fp.json",
)
def testAgentNuclei_whenIisPathTraversalTemplateMatchesGeneric400_shouldNotReport(
    scan_message: message.Message,
    nuclei_agent_no_url_scope: agent_nuclei.AgentNuclei,
    mocker: plugin.MockerFixture,
) -> None:
    """The upstream `CVE-2026-105519` template only compares status codes across probe paths,
    including a malformed `(X(A))` cookieless path; a healthy IIS/ASP.NET server that rejects the
    malformed path with 400 and serves another baseline produces the same delta without any
    exploit signature, so the finding is a false positive and must not be reported."""
    mocker.patch("subprocess.run", return_value=None)
    mock_report_vulnerability = mocker.patch(
        "agent.agent_nuclei.AgentNuclei.report_vulnerability", return_value=None
    )

    nuclei_agent_no_url_scope.process(scan_message)

    mock_report_vulnerability.assert_not_called()


@mock.patch(
    "agent.agent_nuclei.OUTPUT_PATH", "./tests/result_nuclei_php2shell_eol_fp.json"
)
def testAgentNuclei_whenPhp2ShellEolBranchTemplateMatches_shouldNotReport(
    scan_message: message.Message,
    nuclei_agent_no_url_scope: agent_nuclei.AgentNuclei,
    mocker: plugin.MockerFixture,
) -> None:
    """The upstream `CVE-2026-109618` template's `version-eol-branch` matcher labels an
    end-of-life PHP version disclosed in the X-Powered-By header as an active crash, even though
    the template only reaches that matcher when no memory-exhaustion/OOM crash was observed, so
    the active-crash claim is unsupported and the finding must not be reported."""
    mocker.patch("subprocess.run", return_value=None)
    mock_report_vulnerability = mocker.patch(
        "agent.agent_nuclei.AgentNuclei.report_vulnerability", return_value=None
    )

    nuclei_agent_no_url_scope.process(scan_message)

    assert mock_report_vulnerability.called is False


@mock.patch(
    "agent.agent_nuclei.OUTPUT_PATH", "./tests/result_nuclei_lgcookieslaw_fp.json"
)
def testAgentNuclei_whenLgcookieslawTemplateMatches_shouldNotReport(
    scan_message: message.Message,
    nuclei_agent_no_url_scope: agent_nuclei.AgentNuclei,
    mocker: plugin.MockerFixture,
) -> None:
    """Suppress both timing matchers from the upstream and KEV template copies."""
    mocker.patch("subprocess.run", return_value=None)
    mock_report_vulnerability = mocker.patch(
        "agent.agent_nuclei.AgentNuclei.report_vulnerability", return_value=None
    )

    nuclei_agent_no_url_scope.process(scan_message)

    mock_report_vulnerability.assert_not_called()


@mock.patch(
    "agent.agent_nuclei.OUTPUT_PATH", "./tests/result_nuclei_weak_csp_subdomain_fp.json"
)
def testAgentNuclei_whenWeakCspFlagsOnlySubdomainWildcard_shouldNotReport(
    scan_message: message.Message,
    nuclei_agent_no_url_scope: agent_nuclei.AgentNuclei,
    mocker: plugin.MockerFixture,
) -> None:
    """The upstream `weak-csp-detect` template's `unsafe-script-src` matcher treats a subdomain
    wildcard (`*.arkoselabs.com`) as a bare any-origin `*`, but a policy whose script-src carries
    no `'unsafe-inline'`/`'unsafe-eval'`/`data:`/`blob:`/any-origin source is not weak, so the
    finding is a false positive and must not be reported."""
    mocker.patch("subprocess.run", return_value=None)
    mock_report_vulnerability = mocker.patch(
        "agent.agent_nuclei.AgentNuclei.report_vulnerability", return_value=None
    )

    nuclei_agent_no_url_scope.process(scan_message)

    mock_report_vulnerability.assert_not_called()


@mock.patch(
    "agent.agent_nuclei.OUTPUT_PATH",
    "./tests/result_nuclei_weak_csp_default_src_fp.json",
)
def testAgentNuclei_whenWeakCspFlagsOnlySubdomainWildcardInDefaultSrc_shouldNotReport(
    scan_message: message.Message,
    nuclei_agent_no_url_scope: agent_nuclei.AgentNuclei,
    mocker: plugin.MockerFixture,
) -> None:
    """The `unsafe-default-src` matcher of the same template has the same subdomain-wildcard bug;
    a default-src that only permits subdomain wildcards is not a weak policy."""
    mocker.patch("subprocess.run", return_value=None)
    mock_report_vulnerability = mocker.patch(
        "agent.agent_nuclei.AgentNuclei.report_vulnerability", return_value=None
    )

    nuclei_agent_no_url_scope.process(scan_message)

    mock_report_vulnerability.assert_not_called()


@mock.patch(
    "agent.agent_nuclei.OUTPUT_PATH",
    "./tests/result_nuclei_weak_csp_cloudflare_fp.json",
)
def testAgentNuclei_whenWeakCspMatchesCloudflareChallengePage_shouldNotReport(
    scan_message: message.Message,
    nuclei_agent_no_url_scope: agent_nuclei.AgentNuclei,
    mocker: plugin.MockerFixture,
) -> None:
    """The upstream `weak-csp-detect` template evaluates the CSP header of the first response it
    gets. A Cloudflare 403 challenge page carries Cloudflare's shared edge CSP policy, not the
    application's, so the finding is a false positive and must not be reported."""
    mocker.patch("subprocess.run", return_value=None)
    mock_report_vulnerability = mocker.patch(
        "agent.agent_nuclei.AgentNuclei.report_vulnerability", return_value=None
    )

    nuclei_agent_no_url_scope.process(scan_message)

    mock_report_vulnerability.assert_not_called()


@pytest.mark.parametrize(
    ("nuclei_data_dict", "expected"),
    [
        (
            {
                "template-id": agent_nuclei.WEAK_CSP_DETECT_TEMPLATE_ID,
                "response": "HTTP/1.1 403 Forbidden\r\nServer: cloudflare\r\n"
                "Cf-Mitigated: challenge\r\n\r\nBlocked",
            },
            True,
        ),
        (
            {
                "template-id": agent_nuclei.WEAK_CSP_DETECT_TEMPLATE_ID,
                "response": "HTTP/1.1 200 OK\r\nServer: cloudflare\r\n"
                "Cf-Mitigated: challenge\r\n"
                "Content-Security-Policy: script-src 'unsafe-inline'\r\n\r\nOK",
            },
            False,
        ),
        (
            {
                "template-id": agent_nuclei.WEAK_CSP_DETECT_TEMPLATE_ID,
                "response": "HTTP/1.1 403 Forbidden\r\nServer: cloudflare\r\n\r\n"
                "Redirecting to #4c18f748d76749d681ab6805e0499b4c",
            },
            True,
        ),
        (
            {
                "template-id": agent_nuclei.WEAK_CSP_DETECT_TEMPLATE_ID,
                "response": "HTTP/1.1 403 Forbidden\r\nServer: cloudflare\r\n\r\n"
                "<html><title>Just a moment...</title></html>",
            },
            True,
        ),
        (
            {
                "template-id": "csp-script-src-wildcard",
                "response": "HTTP/1.1 403 Forbidden\r\nServer: cloudflare\r\n\r\n"
                "Redirecting to #4c18f748d76749d681ab6805e0499b4c",
            },
            False,
        ),
        ({"template-id": agent_nuclei.WEAK_CSP_DETECT_TEMPLATE_ID}, False),
        (
            {"template-id": agent_nuclei.WEAK_CSP_DETECT_TEMPLATE_ID, "response": ""},
            False,
        ),
        (
            {
                "template-id": agent_nuclei.WEAK_CSP_DETECT_TEMPLATE_ID,
                "response": 123,
            },
            False,
        ),
        (
            {
                "template-id": agent_nuclei.WEAK_CSP_DETECT_TEMPLATE_ID,
                "response": "HTTP/1.1 200 OK\r\nServer: cloudflare\r\n"
                "Content-Security-Policy: script-src 'unsafe-inline'\r\n\r\n"
                "Redirecting to #4c18f748d76749d681ab6805e0499b4c",
            },
            False,
        ),
        (
            {
                "template-id": agent_nuclei.WEAK_CSP_DETECT_TEMPLATE_ID,
                "response": "HTTP/1.1 403 Forbidden\r\nServer: nginx\r\n\r\n"
                "Redirecting to #4c18f748d76749d681ab6805e0499b4c",
            },
            False,
        ),
        (
            {
                "template-id": agent_nuclei.WEAK_CSP_DETECT_TEMPLATE_ID,
                "response": "HTTP/1.1 403 Forbidden\r\nServer: cloudflare\r\n\r\n"
                "<html><body>Forbidden</body></html>",
            },
            False,
        ),
        (
            {
                "template-id": agent_nuclei.WEAK_CSP_DETECT_TEMPLATE_ID,
                "response": "HTTP/1.1 403 Forbidden\r\nServer: cloudflare\r\n",
            },
            False,
        ),
        (
            {
                "template-id": agent_nuclei.WEAK_CSP_DETECT_TEMPLATE_ID,
                "response": "HTTP/1.1 403 Forbidden\r\n\r\n"
                "Redirecting to #4c18f748d76749d681ab6805e0499b4c",
            },
            False,
        ),
    ],
    ids=[
        "cf-mitigated-challenge",
        "successful-response-with-cf-mitigated",
        "redirect-challenge-stub",
        "just-a-moment-challenge",
        "different-template-id",
        "missing-response",
        "empty-response",
        "non-string-response",
        "non-403-application-response",
        "non-cloudflare-server",
        "cloudflare-app-error-page",
        "missing-header-separator",
        "missing-server-header",
    ],
)
def testIsWeakCspCloudflareChallengeFp_whenConservativeBranches_returnsExpected(
    nuclei_data_dict: dict[str, Any], expected: bool
) -> None:
    """Only a Cloudflare challenge page suppresses the finding; another template, malformed or
    non-error responses, a non-Cloudflare server and a genuine Cloudflare-fronted application
    page must stay reportable."""
    assert (
        agent_nuclei._is_weak_csp_cloudflare_challenge_fp(nuclei_data_dict) is expected
    )


@mock.patch(
    "agent.agent_nuclei.OUTPUT_PATH",
    "./tests/result_nuclei_csp_script_src_subdomain_fp.json",
)
def testAgentNuclei_whenCspScriptSrcWildcardMatchesOnlySubdomainWildcard_shouldNotReport(
    scan_message: message.Message,
    nuclei_agent_no_url_scope: agent_nuclei.AgentNuclei,
    mocker: plugin.MockerFixture,
) -> None:
    """The upstream `csp-script-src-wildcard` template's regex matches any `*` in the
    `script-src` directive, including subdomain-scoped wildcards (`*.arkoselabs.com`) that
    do not let scripts load from any origin, so the finding is a false positive."""
    mocker.patch("subprocess.run", return_value=None)
    mock_report_vulnerability = mocker.patch(
        "agent.agent_nuclei.AgentNuclei.report_vulnerability", return_value=None
    )

    nuclei_agent_no_url_scope.process(scan_message)

    mock_report_vulnerability.assert_not_called()


@pytest.mark.parametrize(
    "script_policy",
    [
        "script-src 'self' *.arkoselabs.com",
        "script-src 'self' https://*.google-analytics.com",
        "script-src 'self' 127.0.0.1:*",
        "script-src 'self' 'nonce-*'",
        "script-src 'self' http://[::1]:8080/*",
        "script-src 'self' *.arkoselabs.com data: blob:",
    ],
)
def testAgentNuclei_whenCspScriptSrcWildcardAllowsOnlyScopedSources_shouldNotReport(
    script_policy: str,
    tmp_path: pathlib.Path,
    scan_message: message.Message,
    nuclei_agent_no_url_scope: agent_nuclei.AgentNuclei,
    mocker: plugin.MockerFixture,
) -> None:
    """Suppress scoped sources in script-src while preserving the template's wildcard case."""
    fixture = pathlib.Path("tests/result_nuclei_csp_script_src_subdomain_fp.json")
    result = fixture.read_text().replace(
        "script-src 'self' *.arkoselabs.com *.funcaptcha.com", script_policy
    )
    output = tmp_path / "nuclei.json"
    output.write_text(result)
    mocker.patch("agent.agent_nuclei.OUTPUT_PATH", str(output))
    mocker.patch("subprocess.run", return_value=None)
    mock_report_vulnerability = mocker.patch(
        "agent.agent_nuclei.AgentNuclei.report_vulnerability", return_value=None
    )

    nuclei_agent_no_url_scope.process(scan_message)

    mock_report_vulnerability.assert_not_called()


@pytest.mark.parametrize(
    "script_policy",
    [
        "script-src 'self' *",
        "script-src https://*",
        "script-src http://*",
        "script-src wss://*",
        "script-src https://*:*",
        "script-src *:*",
        "script-src *:443",
        "script-src 'self' *.example.com *",
        "script-src 'self'; script-src-elem https://*",
    ],
)
def testAgentNuclei_whenCspScriptSrcWildcardAllowsAnyOrigin_shouldReport(
    script_policy: str,
    tmp_path: pathlib.Path,
    scan_message: message.Message,
    nuclei_agent_no_url_scope: agent_nuclei.AgentNuclei,
    mocker: plugin.MockerFixture,
) -> None:
    """Keep every any-origin wildcard form in script-src and its subdirectives reported."""
    fixture = pathlib.Path("tests/result_nuclei_csp_script_src_any_origin.json")
    result = fixture.read_text().replace("script-src 'self' *", script_policy)
    output = tmp_path / "nuclei.json"
    output.write_text(result)
    mocker.patch("agent.agent_nuclei.OUTPUT_PATH", str(output))
    mocker.patch("subprocess.run", return_value=None)
    mock_report_vulnerability = mocker.patch(
        "agent.agent_nuclei.AgentNuclei.report_vulnerability", return_value=None
    )

    nuclei_agent_no_url_scope.process(scan_message)

    mock_report_vulnerability.assert_called_once()


@pytest.mark.parametrize(
    "response_value",
    [
        "",
        None,
        123,
        "HTTP/1.1 200 OK\r\nContent-Security-Policy: connect-src *.example.com\r\n\r\n",
        "HTTP/1.1 200 OK\r\nContent-Security-Policy-Report-Only: script-src 'self' *.arkoselabs.com\r\n\r\n",
    ],
)
def testAgentNuclei_whenCspScriptSrcWildcardResponseIsUnclassifiable_shouldReport(
    response_value: object,
    tmp_path: pathlib.Path,
    scan_message: message.Message,
    nuclei_agent_no_url_scope: agent_nuclei.AgentNuclei,
    mocker: plugin.MockerFixture,
) -> None:
    """Keep conservative reporting for empty, non-string or unmatched responses."""
    fixture = pathlib.Path("tests/result_nuclei_csp_script_src_subdomain_fp.json")
    result = json.loads(fixture.read_text())
    result["response"] = response_value
    output = tmp_path / "nuclei.json"
    output.write_text(json.dumps(result))
    mocker.patch("agent.agent_nuclei.OUTPUT_PATH", str(output))
    mocker.patch("subprocess.run", return_value=None)
    mock_report_vulnerability = mocker.patch(
        "agent.agent_nuclei.AgentNuclei.report_vulnerability", return_value=None
    )

    nuclei_agent_no_url_scope.process(scan_message)

    mock_report_vulnerability.assert_called_once()


def testAgentNuclei_whenCspScriptSrcWildcardResponseMissing_shouldReport(
    tmp_path: pathlib.Path,
    scan_message: message.Message,
    nuclei_agent_no_url_scope: agent_nuclei.AgentNuclei,
    mocker: plugin.MockerFixture,
) -> None:
    """Keep conservative reporting when the event carries no response field."""
    fixture = pathlib.Path("tests/result_nuclei_csp_script_src_subdomain_fp.json")
    result = json.loads(fixture.read_text())
    result.pop("response")
    output = tmp_path / "nuclei.json"
    output.write_text(json.dumps(result))
    mocker.patch("agent.agent_nuclei.OUTPUT_PATH", str(output))
    mocker.patch("subprocess.run", return_value=None)
    mock_report_vulnerability = mocker.patch(
        "agent.agent_nuclei.AgentNuclei.report_vulnerability", return_value=None
    )

    nuclei_agent_no_url_scope.process(scan_message)

    mock_report_vulnerability.assert_called_once()


@mock.patch(
    "agent.agent_nuclei.OUTPUT_PATH",
    "./tests/result_nuclei_csp_report_only_redirect_fp.json",
)
def testAgentNuclei_whenCspReportOnlyMatchesRedirect_shouldNotReport(
    scan_message: message.Message,
    nuclei_agent_no_url_scope: agent_nuclei.AgentNuclei,
    mocker: plugin.MockerFixture,
) -> None:
    """The upstream `csp-report-only-only` template flags any response carrying only a
    Content-Security-Policy-Report-Only header. A 302 redirect has no document content to
    protect, so the finding is a false positive and must not be reported."""
    mocker.patch("subprocess.run", return_value=None)
    mock_report_vulnerability = mocker.patch(
        "agent.agent_nuclei.AgentNuclei.report_vulnerability", return_value=None
    )

    nuclei_agent_no_url_scope.process(scan_message)

    mock_report_vulnerability.assert_not_called()


@mock.patch(
    "agent.agent_nuclei.OUTPUT_PATH",
    "./tests/result_nuclei_csp_report_only_content.json",
)
def testAgentNuclei_whenCspReportOnlyMatchesContentPage_shouldReport(
    scan_message: message.Message,
    nuclei_agent_no_url_scope: agent_nuclei.AgentNuclei,
    mocker: plugin.MockerFixture,
) -> None:
    """A 200 content page that only carries a report-only CSP keeps its finding reported: the
    suppression only covers redirect responses."""
    mocker.patch("subprocess.run", return_value=None)
    mock_report_vulnerability = mocker.patch(
        "agent.agent_nuclei.AgentNuclei.report_vulnerability", return_value=None
    )

    nuclei_agent_no_url_scope.process(scan_message)

    mock_report_vulnerability.assert_called_once()
    assert (
        mock_report_vulnerability.call_args.kwargs["entry"].title
        == "CSP Report-Only Without Enforcing"
    )


@pytest.mark.parametrize(
    ("nuclei_data_dict", "expected"),
    [
        (
            {
                "template-id": agent_nuclei.CSP_REPORT_ONLY_ONLY_TEMPLATE_ID,
                "response": "HTTP/1.1 302 Found\r\nLocation: /login/\r\n\r\n",
            },
            True,
        ),
        (
            {
                "template-id": agent_nuclei.CSP_REPORT_ONLY_ONLY_TEMPLATE_ID,
                "response": "HTTP/1.1 301 Moved Permanently\r\nlocation: https://example.com/\r\n\r\n",
            },
            True,
        ),
        (
            {
                "template-id": agent_nuclei.CSP_REPORT_ONLY_ONLY_TEMPLATE_ID,
                "response": "HTTP/1.1 303 See Other\r\nLocation: /done\r\n\r\n",
            },
            True,
        ),
        (
            {
                "template-id": agent_nuclei.CSP_REPORT_ONLY_ONLY_TEMPLATE_ID,
                "response": "HTTP/1.1 307 Temporary Redirect\r\nLocation: /next\r\n\r\n",
            },
            True,
        ),
        (
            {
                "template-id": agent_nuclei.CSP_REPORT_ONLY_ONLY_TEMPLATE_ID,
                "response": "HTTP/1.1 308 Permanent Redirect\r\nLocation: /next\r\n\r\n",
            },
            True,
        ),
        (
            {
                "template-id": agent_nuclei.CSP_REPORT_ONLY_ONLY_TEMPLATE_ID,
                "response": "HTTP/1.1 200 OK\r\n"
                "Content-Security-Policy-Report-Only: default-src 'self'\r\n\r\nOK",
            },
            False,
        ),
        (
            {
                "template-id": agent_nuclei.CSP_REPORT_ONLY_ONLY_TEMPLATE_ID,
                "response": "HTTP/1.1 200 OK\r\nLocation: /somewhere\r\n\r\nOK",
            },
            False,
        ),
        (
            {
                "template-id": agent_nuclei.CSP_REPORT_ONLY_ONLY_TEMPLATE_ID,
                "response": "HTTP/1.1 300 Multiple Choices\r\nLocation: /choice\r\n\r\n",
            },
            False,
        ),
        (
            {
                "template-id": agent_nuclei.CSP_REPORT_ONLY_ONLY_TEMPLATE_ID,
                "response": "HTTP/1.1 304 Not Modified\r\nLocation: /cached\r\n\r\n",
            },
            False,
        ),
        (
            {
                "template-id": agent_nuclei.CSP_REPORT_ONLY_ONLY_TEMPLATE_ID,
                "response": "HTTP/1.1 302 Found\r\nServer: nginx\r\n\r\n",
            },
            False,
        ),
        (
            {
                "template-id": agent_nuclei.CSP_REPORT_ONLY_ONLY_TEMPLATE_ID,
                "response": "HTTP/1.1 302 Found\r\nLocation: \r\n\r\n",
            },
            False,
        ),
        (
            {
                "template-id": agent_nuclei.CSP_REPORT_ONLY_ONLY_TEMPLATE_ID,
                "response": "not an http response\r\nLocation: /login/\r\n\r\n",
            },
            False,
        ),
        (
            {
                "template-id": "csp-script-src-wildcard",
                "response": "HTTP/1.1 302 Found\r\nLocation: /login/\r\n\r\n",
            },
            False,
        ),
        (
            {"template-id": agent_nuclei.CSP_REPORT_ONLY_ONLY_TEMPLATE_ID},
            False,
        ),
        (
            {
                "template-id": agent_nuclei.CSP_REPORT_ONLY_ONLY_TEMPLATE_ID,
                "response": "",
            },
            False,
        ),
        (
            {
                "template-id": agent_nuclei.CSP_REPORT_ONLY_ONLY_TEMPLATE_ID,
                "response": 123,
            },
            False,
        ),
    ],
    ids=[
        "302-redirect",
        "301-redirect-lowercase-location",
        "303-see-other",
        "307-temporary-redirect",
        "308-permanent-redirect",
        "200-content-page",
        "200-with-location",
        "300-multiple-choices",
        "304-not-modified",
        "302-missing-location",
        "302-empty-location",
        "unparseable-status",
        "different-template-id",
        "missing-response",
        "empty-response",
        "non-string-response",
    ],
)
def testIsCspReportOnlyRedirectFp_whenConservativeBranches_returnsExpected(
    nuclei_data_dict: dict[str, Any], expected: bool
) -> None:
    """Only redirect status responses carrying a Location header suppress the finding; content
    pages, other 3xx statuses, malformed responses and other templates stay reportable."""
    assert agent_nuclei._is_csp_report_only_redirect_fp(nuclei_data_dict) is expected


@pytest.mark.parametrize(
    "script_policy",
    [
        "script-src 'self' *",
        "script-src https://*",
        "script-src http://*",
        "script-src wss://*",
        "script-src https://*:*",
        "script-src *:*",
        "script-src *:443",
        "script-src 'UNSAFE-INLINE'",
        "script-src DATA:",
        "script-src BLOB:",
        "script-src 'self'; script-src-elem https://*",
        "script-src 'self'; script-src-attr 'unsafe-inline'",
    ],
)
def testAgentNuclei_whenWeakCspAllowsUnsafeScriptSources_shouldReport(
    script_policy: str,
    tmp_path: pathlib.Path,
    scan_message: message.Message,
    nuclei_agent_no_url_scope: agent_nuclei.AgentNuclei,
    mocker: plugin.MockerFixture,
) -> None:
    """Keep findings for unsafe sources in script-src and its CSP Level 3 variants."""
    fixture = pathlib.Path("tests/result_nuclei_weak_csp_any_origin.json")
    result = fixture.read_text().replace("script-src 'self' *", script_policy)
    output = tmp_path / "nuclei.json"
    output.write_text(result)
    mocker.patch("agent.agent_nuclei.OUTPUT_PATH", str(output))
    mocker.patch("subprocess.run", return_value=None)
    mock_report_vulnerability = mocker.patch(
        "agent.agent_nuclei.AgentNuclei.report_vulnerability", return_value=None
    )

    nuclei_agent_no_url_scope.process(scan_message)

    mock_report_vulnerability.assert_called_once()


@mock.patch(
    "agent.agent_nuclei.OUTPUT_PATH",
    "./tests/result_nuclei_s3_detect_cloudfront_fp.json",
)
def testAgentNuclei_whenS3DetectMatchesCloudFrontError_shouldNotReport(
    scan_message: message.Message,
    nuclei_agent_no_url_scope: agent_nuclei.AgentNuclei,
    mocker: plugin.MockerFixture,
) -> None:
    """The `s3-detect` template's body regex matches generic AWS error codes that CloudFront also
    returns: a CloudFront `InvalidURI` 400 page (Server: CloudFront, no S3 header markers) is not
    an S3 bucket, so the finding must not be reported."""
    mocker.patch("subprocess.run", return_value=None)
    mock_report_vulnerability = mocker.patch(
        "agent.agent_nuclei.AgentNuclei.report_vulnerability", return_value=None
    )

    nuclei_agent_no_url_scope.process(scan_message)

    mock_report_vulnerability.assert_not_called()


@mock.patch(
    "agent.agent_nuclei.OUTPUT_PATH",
    "./tests/result_nuclei_s3_detect_real.json",
)
def testAgentNuclei_whenS3DetectMatchesRealS3Response_shouldReport(
    scan_message: message.Message,
    nuclei_agent_no_url_scope: agent_nuclei.AgentNuclei,
    mocker: plugin.MockerFixture,
) -> None:
    """A response that carries the S3 header markers (Server: AmazonS3, x-amz-request-id,
    x-amz-id-2) is a real S3 bucket response and must still be reported: the s3-detect
    suppression only covers non-S3 error pages."""
    mocker.patch("subprocess.run", return_value=None)
    mock_report_vulnerability = mocker.patch(
        "agent.agent_nuclei.AgentNuclei.report_vulnerability", return_value=None
    )

    nuclei_agent_no_url_scope.process(scan_message)

    mock_report_vulnerability.assert_called_once()


@mock.patch(
    "agent.agent_nuclei.OUTPUT_PATH", "./tests/result_nuclei_missing_sri_waf_fp.json"
)
def testAgentNuclei_whenMissingSriMatchesAwsWafInterstitial_shouldNotReport(
    scan_message: message.Message,
    nuclei_agent_no_url_scope: agent_nuclei.AgentNuclei,
    mocker: plugin.MockerFixture,
) -> None:
    """The upstream `missing-sri` template reports any HTML page that loads an external script
    without SRI. When AWS WAF serves its CAPTCHA/challenge interstitial instead of the
    application's page (marked by the `X-Amzn-Waf-Action` header), the flagged scripts are
    AWS-owned anti-bot scripts, so the finding is a false positive and must not be reported."""
    mocker.patch("subprocess.run", return_value=None)
    mock_report_vulnerability = mocker.patch(
        "agent.agent_nuclei.AgentNuclei.report_vulnerability", return_value=None
    )

    nuclei_agent_no_url_scope.process(scan_message)

    mock_report_vulnerability.assert_not_called()


@mock.patch(
    "agent.agent_nuclei.OUTPUT_PATH", "./tests/result_nuclei_missing_sri_app.json"
)
def testAgentNuclei_whenMissingSriMatchesApplicationPage_shouldReport(
    scan_message: message.Message,
    nuclei_agent_no_url_scope: agent_nuclei.AgentNuclei,
    mocker: plugin.MockerFixture,
) -> None:
    """A genuine application page that loads an external script without SRI must still be reported:
    the missing-sri suppression only covers AWS WAF challenge/captcha interstitials."""
    mocker.patch("subprocess.run", return_value=None)
    mock_report_vulnerability = mocker.patch(
        "agent.agent_nuclei.AgentNuclei.report_vulnerability", return_value=None
    )

    nuclei_agent_no_url_scope.process(scan_message)

    mock_report_vulnerability.assert_called_once()
    assert (
        "Missing Subresource Integrity"
        in mock_report_vulnerability.call_args.kwargs["entry"].title
    )


@mock.patch(
    "agent.agent_nuclei.OUTPUT_PATH", "./tests/result_nuclei_generic_tokens_fp.json"
)
def testAgentNuclei_whenGenericTokensMatchesBenignDataField_shouldNotReport(
    scan_message: message.Message,
    nuclei_agent_no_url_scope: agent_nuclei.AgentNuclei,
    mocker: plugin.MockerFixture,
) -> None:
    """The upstream `generic-tokens` template fires on any field whose name contains a token-like
    word with a 10+ character value, so a benign JSON data field naming a resource identifier
    (e.g. `"image_key":"nuds_flags_morocco"`) is reported as a "Generic Token". Such a value is a
    lowercase snake_case identifier, not a credential, so the finding must not be reported."""
    mocker.patch("subprocess.run", return_value=None)
    mock_report_vulnerability = mocker.patch(
        "agent.agent_nuclei.AgentNuclei.report_vulnerability", return_value=None
    )

    nuclei_agent_no_url_scope.process(scan_message)

    mock_report_vulnerability.assert_not_called()


@mock.patch(
    "agent.agent_nuclei.OUTPUT_PATH", "./tests/result_nuclei_generic_tokens_real.json"
)
def testAgentNuclei_whenGenericTokensMatchesCredentialValue_shouldReport(
    scan_message: message.Message,
    nuclei_agent_no_url_scope: agent_nuclei.AgentNuclei,
    mocker: plugin.MockerFixture,
) -> None:
    """A genuine credential value (uppercase, dots, base64 — not a snake_case identifier) must
    still be reported: the generic-tokens suppression only covers benign lowercase
    underscore-separated resource identifiers."""
    mocker.patch("subprocess.run", return_value=None)
    mock_report_vulnerability = mocker.patch(
        "agent.agent_nuclei.AgentNuclei.report_vulnerability", return_value=None
    )

    nuclei_agent_no_url_scope.process(scan_message)

    mock_report_vulnerability.assert_called_once()


@pytest.mark.parametrize(
    "value",
    [
        "sk_test_abcdefghijklmnop",
        "sk_live_abcdefghijklmnop",
        "rk_live_abcdefghijklmnop",
        "pk_live_abcdefghijklmnop",
        "ghp_abcdefghijklmnop",
        "github_pat_abcdefghijklmnop",
        "glpat-abcdefghijklmnop",
        "xoxb-abcdefghijklmnop",
        "AKIAABCDEFGHIJKLMNOP",
        "eyJabcdef.abcdef",
        "SG.abcdef.abcdef",
        "super_secret_passw0rd",
        "super_secret_password",
        "unknown_resource_name",
    ],
)
def testGenericTokens_whenCredentialOrUnknownIdentifier_shouldKeepFinding(
    value: str,
) -> None:
    """Token prefixes and password-like identifiers must remain reportable."""
    result = {"template-id": "generic-tokens", "extracted-results": [f'key":"{value}"']}

    assert agent_nuclei._is_generic_tokens_false_positive(result) is False


@pytest.mark.parametrize(
    "value", ["nuds_flags_morocco", "NUDS_FLAGS_MOROCCO", "Nuds_Flags_Morocco"]
)
def testGenericTokens_whenKnownFlagResource_shouldSuppressRegardlessOfCase(
    value: str,
) -> None:
    """Known flag identifiers are benign in either body case."""
    result = {"template-id": "generic-tokens", "extracted-results": [f'key":"{value}"']}

    assert agent_nuclei._is_generic_tokens_false_positive(result) is True


@pytest.mark.parametrize(
    "other", ['password":"super_secret_passw0rd"', "unparseable", None]
)
def testGenericTokens_whenMixedExtraction_shouldKeepFinding(other: str | None) -> None:
    """One benign extraction cannot hide credentials or an unparseable match."""
    result = {
        "template-id": "generic-tokens",
        "extracted-results": ['key":"nuds_flags_morocco"', other],
    }

    assert agent_nuclei._is_generic_tokens_false_positive(result) is False


@mock.patch(
    "agent.agent_nuclei.OUTPUT_PATH",
    "./tests/result_nuclei_http_missing_security_headers_429_fp.json",
)
def testAgentNuclei_whenHttpMissingSecurityHeadersMatchesErrorResponse_shouldNotReport(
    scan_message: message.Message,
    nuclei_agent_no_url_scope: agent_nuclei.AgentNuclei,
    mocker: plugin.MockerFixture,
) -> None:
    """The upstream `http-missing-security-headers` template reports the absence of a security
    header whatever the HTTP status. A 429 rate-limit/error page served by the edge (not the
    application) does not reflect the application's header posture, so a missing header on it is a
    false positive and must not be reported."""
    mocker.patch("subprocess.run", return_value=None)
    mock_report_vulnerability = mocker.patch(
        "agent.agent_nuclei.AgentNuclei.report_vulnerability", return_value=None
    )

    nuclei_agent_no_url_scope.process(scan_message)

    mock_report_vulnerability.assert_not_called()


@mock.patch(
    "agent.agent_nuclei.OUTPUT_PATH",
    "./tests/result_nuclei_http_missing_security_headers_200.json",
)
def testAgentNuclei_whenHttpMissingSecurityHeadersMatchesApplicationPage_shouldReport(
    scan_message: message.Message,
    nuclei_agent_no_url_scope: agent_nuclei.AgentNuclei,
    mocker: plugin.MockerFixture,
) -> None:
    """A successful 2xx application page that omits a security header must still be reported: the
    http-missing-security-headers suppression only covers error responses."""
    mocker.patch("subprocess.run", return_value=None)
    mock_report_vulnerability = mocker.patch(
        "agent.agent_nuclei.AgentNuclei.report_vulnerability", return_value=None
    )

    nuclei_agent_no_url_scope.process(scan_message)

    mock_report_vulnerability.assert_called_once()
    assert (
        "HTTP Missing Security Headers"
        in mock_report_vulnerability.call_args.kwargs["entry"].title
    )


@mock.patch(
    "agent.agent_nuclei.OUTPUT_PATH",
    "./tests/result_nuclei_http_missing_security_headers_hsts_plaintext_fp.json",
)
def testAgentNuclei_whenHttpMissingSecurityHeadersMatchesPlaintextHttpHsts_shouldNotReport(
    scan_message: message.Message,
    nuclei_agent_no_url_scope: agent_nuclei.AgentNuclei,
    mocker: plugin.MockerFixture,
) -> None:
    """The upstream `http-missing-security-headers` template also reports the absence of the
    Strict-Transport-Security header on plaintext HTTP responses. Browsers ignore HSTS on non-TLS
    responses, so an HSTS requirement over http:// is meaningless and must not be reported."""
    mocker.patch("subprocess.run", return_value=None)
    mock_report_vulnerability = mocker.patch(
        "agent.agent_nuclei.AgentNuclei.report_vulnerability", return_value=None
    )

    nuclei_agent_no_url_scope.process(scan_message)

    mock_report_vulnerability.assert_not_called()


@mock.patch(
    "agent.agent_nuclei.OUTPUT_PATH",
    "./tests/result_nuclei_http_missing_security_headers_hsts_https.json",
)
def testAgentNuclei_whenHttpMissingSecurityHeadersMatchesHttpsHsts_shouldReport(
    scan_message: message.Message,
    nuclei_agent_no_url_scope: agent_nuclei.AgentNuclei,
    mocker: plugin.MockerFixture,
) -> None:
    """An https:// application page that omits Strict-Transport-Security must still be reported:
    the plaintext-HSTS suppression only covers http:// responses."""
    mocker.patch("subprocess.run", return_value=None)
    mock_report_vulnerability = mocker.patch(
        "agent.agent_nuclei.AgentNuclei.report_vulnerability", return_value=None
    )

    nuclei_agent_no_url_scope.process(scan_message)

    mock_report_vulnerability.assert_called_once()
    assert (
        "HTTP Missing Security Headers"
        in mock_report_vulnerability.call_args.kwargs["entry"].title
    )


@mock.patch(
    "agent.agent_nuclei.OUTPUT_PATH",
    "./tests/result_nuclei_weak_hsts_duplicate_fp.json",
)
def testAgentNuclei_whenWeakHstsMatchesDuplicateCompliantHeader_shouldNotReport(
    scan_message: message.Message,
    nuclei_agent_no_url_scope: agent_nuclei.AgentNuclei,
    mocker: plugin.MockerFixture,
) -> None:
    """The upstream `weak-hsts-detect` matcher reports any Strict-Transport-Security header with a
    max-age below one year, even when a later duplicate is weaker than a compliant first header.
    Per RFC 6797 a user agent processes only the first STS header, so the effective policy here is
    one year and the finding must not be reported."""
    mocker.patch("subprocess.run", return_value=None)
    mock_report_vulnerability = mocker.patch(
        "agent.agent_nuclei.AgentNuclei.report_vulnerability", return_value=None
    )

    nuclei_agent_no_url_scope.process(scan_message)

    mock_report_vulnerability.assert_not_called()


@mock.patch(
    "agent.agent_nuclei.OUTPUT_PATH", "./tests/result_nuclei_weak_hsts_weak.json"
)
def testAgentNuclei_whenWeakHstsFirstHeaderIsWeak_shouldReport(
    scan_message: message.Message,
    nuclei_agent_no_url_scope: agent_nuclei.AgentNuclei,
    mocker: plugin.MockerFixture,
) -> None:
    """A response whose first Strict-Transport-Security header is genuinely weak (max-age below one
    year) must still be reported: the weak-hsts suppression only covers a compliant first header
    with a weaker later duplicate."""
    mocker.patch("subprocess.run", return_value=None)
    mock_report_vulnerability = mocker.patch(
        "agent.agent_nuclei.AgentNuclei.report_vulnerability", return_value=None
    )

    nuclei_agent_no_url_scope.process(scan_message)

    mock_report_vulnerability.assert_called_once()
    assert (
        "Weak HTTP Strict-Transport-Security - Detect"
        in mock_report_vulnerability.call_args.kwargs["entry"].title
    )


@pytest.mark.parametrize(
    "header_value,expected",
    [
        ("max-age=31536000; includeSubDomains; preload", 31536000),
        ("max-age=300; includeSubDomains", 300),
        ("MAX-AGE=63072000; includeSubDomains", 63072000),
        ("includeSubDomains; max-age=60", 60),
        ("includeSubDomains; preload", None),
        ("max-age=abc", None),
        ("", None),
    ],
)
def testAgentNuclei_whenParsingStsMaxAge_shouldReturnSecondsOrNone(
    header_value: str,
    expected: int | None,
) -> None:
    """The max-age attribute of an STS header value drives the weak-HSTS suppression."""
    assert agent_nuclei._sts_max_age(header_value) == expected


@mock.patch(
    "agent.agent_nuclei.OUTPUT_PATH", "./tests/result_nuclei_tech_detect_vercel_fp.json"
)
def testAgentNuclei_whenTechDetectMatchesVercelCheckpoint_shouldNotReport(
    scan_message: message.Message,
    nuclei_agent_no_url_scope: agent_nuclei.AgentNuclei,
    mocker: plugin.MockerFixture,
) -> None:
    """The upstream `tech-detect` template fingerprints the technology of the first page it
    receives. When Vercel's Security Checkpoint answers with its own Astro-built 403 challenge
    interstitial instead of the application's page, the detected Astro is Vercel's, not the
    target's, so the finding is a false positive and must not be reported."""
    mocker.patch("subprocess.run", return_value=None)
    mock_report_vulnerability = mocker.patch(
        "agent.agent_nuclei.AgentNuclei.report_vulnerability", return_value=None
    )

    nuclei_agent_no_url_scope.process(scan_message)

    mock_report_vulnerability.assert_not_called()


@mock.patch(
    "agent.agent_nuclei.OUTPUT_PATH", "./tests/result_nuclei_tech_detect_astro.json"
)
def testAgentNuclei_whenTechDetectMatchesApplicationPage_shouldReport(
    scan_message: message.Message,
    nuclei_agent_no_url_scope: agent_nuclei.AgentNuclei,
    mocker: plugin.MockerFixture,
) -> None:
    """A genuine Astro application page (no Vercel Security Checkpoint challenge headers) must
    still be reported: the tech-detect suppression only covers CDN/WAF challenge interstitials."""
    mocker.patch("subprocess.run", return_value=None)
    mock_report_vulnerability = mocker.patch(
        "agent.agent_nuclei.AgentNuclei.report_vulnerability", return_value=None
    )

    nuclei_agent_no_url_scope.process(scan_message)

    mock_report_vulnerability.assert_called_once()
    assert (
        "Wappalyzer Technology Detection"
        in mock_report_vulnerability.call_args.kwargs["entry"].title
    )


@mock.patch(
    "agent.agent_nuclei.OUTPUT_PATH",
    "./tests/result_nuclei_jboss_verb_bypass_vercel_fp.json",
)
def testAgentNuclei_whenJBossVerbBypassMatchesVercelCheckpoint_shouldNotReport(
    scan_message: message.Message,
    nuclei_agent_no_url_scope: agent_nuclei.AgentNuclei,
    mocker: plugin.MockerFixture,
) -> None:
    """The upstream `CVE-2010-0738` template reports a JBoss web-console authentication bypass from
    a differing HEAD/GET status code on /web-console/ServerInfo.jsp. When Vercel's Security
    Checkpoint answers the GET with its own 403 challenge interstitial while the HEAD passes
    through, the status delta is the Vercel WAF's, not a JBoss console's, so the finding is a false
    positive and must not be reported."""
    mocker.patch("subprocess.run", return_value=None)
    mock_report_vulnerability = mocker.patch(
        "agent.agent_nuclei.AgentNuclei.report_vulnerability", return_value=None
    )

    nuclei_agent_no_url_scope.process(scan_message)

    mock_report_vulnerability.assert_not_called()


@mock.patch(
    "agent.agent_nuclei.OUTPUT_PATH",
    "./tests/result_nuclei_jboss_verb_bypass_real.json",
)
def testAgentNuclei_whenJBossVerbBypassMatchesApplicationPage_shouldReport(
    scan_message: message.Message,
    nuclei_agent_no_url_scope: agent_nuclei.AgentNuclei,
    mocker: plugin.MockerFixture,
) -> None:
    """A genuine JBoss web-console verb-bypass response (no Vercel Security Checkpoint challenge
    headers) must still be reported: the JBoss verb-bypass suppression only covers Vercel challenge
    interstitials."""
    mocker.patch("subprocess.run", return_value=None)
    mock_report_vulnerability = mocker.patch(
        "agent.agent_nuclei.AgentNuclei.report_vulnerability", return_value=None
    )

    nuclei_agent_no_url_scope.process(scan_message)

    mock_report_vulnerability.assert_called_once()
    assert (
        "JBoss JMX/Web Console - Authentication Bypass via HTTP Verb Tampering"
        in mock_report_vulnerability.call_args.kwargs["entry"].title
    )


@mock.patch(
    "agent.agent_nuclei.OUTPUT_PATH",
    "./tests/result_nuclei_http_missing_security_headers_image_fp.json",
)
def testAgentNuclei_whenHttpMissingSecurityHeadersMatchesStaticImage_shouldNotReport(
    scan_message: message.Message,
    nuclei_agent_no_url_scope: agent_nuclei.AgentNuclei,
    mocker: plugin.MockerFixture,
) -> None:
    """The upstream `http-missing-security-headers` template checks document-level headers
    (cross-origin-embedder-policy, ...) on any response whatever its content type. A static media
    response (image/jpeg from a CDN) is never rendered as a document, so a missing document-level
    header there is a false positive and must not be reported."""
    mocker.patch("subprocess.run", return_value=None)
    mock_report_vulnerability = mocker.patch(
        "agent.agent_nuclei.AgentNuclei.report_vulnerability", return_value=None
    )

    nuclei_agent_no_url_scope.process(scan_message)

    mock_report_vulnerability.assert_not_called()


@mock.patch(
    "agent.agent_nuclei.OUTPUT_PATH",
    "./tests/result_nuclei_http_missing_security_headers_image_hsts.json",
)
def testAgentNuclei_whenHttpMissingSecurityHeadersMatchesStaticImageHsts_shouldReport(
    scan_message: message.Message,
    nuclei_agent_no_url_scope: agent_nuclei.AgentNuclei,
    mocker: plugin.MockerFixture,
) -> None:
    """A missing Strict-Transport-Security header on a static media response must still be
    reported: HSTS is a host-level policy that a browser applies to the host regardless of the
    response content type, so the static-media suppression excludes the strict-transport-security
    matcher."""
    mocker.patch("subprocess.run", return_value=None)
    mock_report_vulnerability = mocker.patch(
        "agent.agent_nuclei.AgentNuclei.report_vulnerability", return_value=None
    )

    nuclei_agent_no_url_scope.process(scan_message)

    mock_report_vulnerability.assert_called_once()
    assert (
        "HTTP Missing Security Headers"
        in mock_report_vulnerability.call_args.kwargs["entry"].title
    )


@mock.patch(
    "agent.agent_nuclei.OUTPUT_PATH",
    "./tests/result_nuclei_http_missing_security_headers_svg.json",
)
def testAgentNuclei_whenHttpMissingSecurityHeadersMatchesSvg_shouldReport(
    scan_message: message.Message,
    nuclei_agent_no_url_scope: agent_nuclei.AgentNuclei,
    mocker: plugin.MockerFixture,
) -> None:
    """An `image/svg+xml` response is an active XML document when navigated to directly, so a
    missing document-level header there is a genuine finding and must still be reported."""
    mocker.patch("subprocess.run", return_value=None)
    mock_report_vulnerability = mocker.patch(
        "agent.agent_nuclei.AgentNuclei.report_vulnerability", return_value=None
    )

    nuclei_agent_no_url_scope.process(scan_message)

    mock_report_vulnerability.assert_called_once()
    assert (
        "HTTP Missing Security Headers"
        in mock_report_vulnerability.call_args.kwargs["entry"].title
    )


@mock.patch(
    "agent.agent_nuclei.OUTPUT_PATH",
    "./tests/result_nuclei_http_missing_security_headers_json_fp.json",
)
def testAgentNuclei_whenHttpMissingSecurityHeadersMatchesJsonData_shouldNotReport(
    scan_message: message.Message,
    nuclei_agent_no_url_scope: agent_nuclei.AgentNuclei,
    mocker: plugin.MockerFixture,
) -> None:
    """The upstream `http-missing-security-headers` template checks document-level headers
    (cross-origin-embedder-policy, ...) on any response whatever its content type. A JSON data
    response (application/json from a CDN) is never rendered as a document, so a missing
    document-level header there is a false positive and must not be reported."""
    mocker.patch("subprocess.run", return_value=None)
    mock_report_vulnerability = mocker.patch(
        "agent.agent_nuclei.AgentNuclei.report_vulnerability", return_value=None
    )

    nuclei_agent_no_url_scope.process(scan_message)

    mock_report_vulnerability.assert_not_called()


@mock.patch(
    "agent.agent_nuclei.OUTPUT_PATH",
    "./tests/result_nuclei_http_missing_security_headers_json_xcto.json",
)
def testAgentNuclei_whenHttpMissingSecurityHeadersMatchesJsonContentTypeOptions_shouldReport(
    scan_message: message.Message,
    nuclei_agent_no_url_scope: agent_nuclei.AgentNuclei,
    mocker: plugin.MockerFixture,
) -> None:
    """A missing X-Content-Type-Options header on a JSON response must still be reported:
    nosniff is a resource-level control that applies to JSON data responses, so the JSON
    suppression is restricted to the template's document-level matchers."""
    mocker.patch("subprocess.run", return_value=None)
    mock_report_vulnerability = mocker.patch(
        "agent.agent_nuclei.AgentNuclei.report_vulnerability", return_value=None
    )

    nuclei_agent_no_url_scope.process(scan_message)

    mock_report_vulnerability.assert_called_once()
    assert (
        "HTTP Missing Security Headers"
        in mock_report_vulnerability.call_args.kwargs["entry"].title
    )


@mock.patch(
    "agent.agent_nuclei.OUTPUT_PATH",
    "./tests/result_nuclei_graphql_field_suggestion_syntax_hint_fp.json",
)
def testAgentNuclei_whenGraphqlFieldSuggestionMatchesSyntaxHint_shouldNotReport(
    scan_message: message.Message,
    nuclei_agent_no_url_scope: agent_nuclei.AgentNuclei,
    mocker: plugin.MockerFixture,
) -> None:
    """The upstream `graphql-field-suggestion` template fires on any error body containing `Did
    you mean`. The selection-set validation error (`Field "__schema" of type "Query" must have a
    selection of subfields. Did you mean "__schema { ... }"?`) also contains `Did you mean`, but
    its suggestion is a syntax hint (a selection set), not a schema field name, so no field
    suggestion is disclosed and the finding must not be reported."""
    mocker.patch("subprocess.run", return_value=None)
    mock_report_vulnerability = mocker.patch(
        "agent.agent_nuclei.AgentNuclei.report_vulnerability", return_value=None
    )

    nuclei_agent_no_url_scope.process(scan_message)

    mock_report_vulnerability.assert_not_called()


@mock.patch(
    "agent.agent_nuclei.OUTPUT_PATH",
    "./tests/result_nuclei_graphql_field_suggestion_real.json",
)
def testAgentNuclei_whenGraphqlFieldSuggestionMatchesFieldNameSuggestion_shouldReport(
    scan_message: message.Message,
    nuclei_agent_no_url_scope: agent_nuclei.AgentNuclei,
    mocker: plugin.MockerFixture,
) -> None:
    """A response whose `Did you mean` suggests an actual schema field name (a bare identifier,
    e.g. `Did you mean "directives"?`) is a genuine field-suggestion disclosure and must still be
    reported: the syntax-hint suppression only covers selection-set hints."""
    mocker.patch("subprocess.run", return_value=None)
    mock_report_vulnerability = mocker.patch(
        "agent.agent_nuclei.AgentNuclei.report_vulnerability", return_value=None
    )

    nuclei_agent_no_url_scope.process(scan_message)

    mock_report_vulnerability.assert_called_once()
    assert (
        "GraphQL Field Suggestion Information Disclosure"
        in mock_report_vulnerability.call_args.kwargs["entry"].title
    )


@pytest.mark.parametrize(
    ("nuclei_data_dict", "expected"),
    [
        (
            {
                "template-id": "some-other-template",
                "response": 'Did you mean "x { ... }"?',
            },
            False,
        ),
        (
            {
                "template-id": agent_nuclei.GRAPHQL_FIELD_SUGGESTION_TEMPLATE_ID,
                "response": None,
            },
            False,
        ),
        (
            {
                "template-id": agent_nuclei.GRAPHQL_FIELD_SUGGESTION_TEMPLATE_ID,
                "response": "",
            },
            False,
        ),
        (
            {
                "template-id": agent_nuclei.GRAPHQL_FIELD_SUGGESTION_TEMPLATE_ID,
                "response": 123,
            },
            False,
        ),
        (
            {
                "template-id": agent_nuclei.GRAPHQL_FIELD_SUGGESTION_TEMPLATE_ID,
                "response": "no suggestion in this body",
            },
            False,
        ),
        (
            {
                "template-id": agent_nuclei.GRAPHQL_FIELD_SUGGESTION_TEMPLATE_ID,
                "response": 'Field \\"__schema\\" of type \\"Query\\" must have a selection of '
                'subfields. Did you mean \\"__schema { ... }\\"?',
            },
            True,
        ),
        (
            {
                "template-id": agent_nuclei.GRAPHQL_FIELD_SUGGESTION_TEMPLATE_ID,
                "response": 'Did you mean \\"__schema { ... }\\"? Did you mean \\"directives\\"?',
            },
            False,
        ),
        (
            {
                "template-id": agent_nuclei.GRAPHQL_FIELD_SUGGESTION_TEMPLATE_ID,
                "response": 'Did you mean \\"fieldA, fieldB\\"?',
            },
            False,
        ),
    ],
    ids=[
        "different-template-id",
        "missing-response",
        "empty-response",
        "non-string-response",
        "no-suggestion",
        "selection-set-only",
        "mixed-selection-set-and-field",
        "comma-separated-field-names",
    ],
)
def testIsGraphqlFieldSuggestionSyntaxHintFp_whenConservativeBranches_returnsExpected(
    nuclei_data_dict: dict[str, Any], expected: bool
) -> None:
    """The predicate suppresses only a response whose every `Did you mean` suggestion is a
    selection-set syntax hint; a genuine field-name suggestion, a mixed body or a malformed
    event must stay reportable."""
    assert (
        agent_nuclei._is_graphql_field_suggestion_syntax_hint_fp(nuclei_data_dict)
        is expected
    )


@mock.patch(
    "agent.agent_nuclei.OUTPUT_PATH",
    "./tests/result_nuclei_google_api_key_fp.json",
)
def testAgentNuclei_whenGoogleApiKeyInRequestUrl_shouldNotReport(
    scan_message: message.Message,
    nuclei_agent_no_url_scope: agent_nuclei.AgentNuclei,
    mocker: plugin.MockerFixture,
) -> None:
    """The upstream `google-api-key` template extracts any `AIza...` string from the response
    body. Google API keys are public client identifiers that the scanned client sends to
    Google's own APIs as a `key=` query parameter; Google's error page echoes the requested URL
    (key included) into the body, which the extractor then matches. Such a finding is a false
    positive and must not be reported."""
    mocker.patch("subprocess.run", return_value=None)
    mock_report_vulnerability = mocker.patch(
        "agent.agent_nuclei.AgentNuclei.report_vulnerability", return_value=None
    )

    nuclei_agent_no_url_scope.process(scan_message)

    mock_report_vulnerability.assert_not_called()


@mock.patch(
    "agent.agent_nuclei.OUTPUT_PATH",
    "./tests/result_nuclei_google_api_key_real.json",
)
def testAgentNuclei_whenGoogleApiKeyInResponseBody_shouldReport(
    scan_message: message.Message,
    nuclei_agent_no_url_scope: agent_nuclei.AgentNuclei,
    mocker: plugin.MockerFixture,
) -> None:
    """A Google API key that appears in a response body without being a `key=` query parameter
    of the request URL (e.g. a server-side key exposed in a config dump) is a genuine exposure
    and must still be reported: the suppression only covers the request's own public client
    key."""
    mocker.patch("subprocess.run", return_value=None)
    mock_report_vulnerability = mocker.patch(
        "agent.agent_nuclei.AgentNuclei.report_vulnerability", return_value=None
    )

    nuclei_agent_no_url_scope.process(scan_message)

    mock_report_vulnerability.assert_called_once()
    assert "Google API Key" in mock_report_vulnerability.call_args.kwargs["entry"].title


@pytest.mark.parametrize(
    ("nuclei_data_dict", "expected"),
    [
        (
            {"template-id": "some-other-template", "extracted-results": ["AIzaSyX"]},
            False,
        ),
        (
            {"template-id": agent_nuclei.GOOGLE_API_KEY_TEMPLATE_ID},
            False,
        ),
        (
            {
                "template-id": agent_nuclei.GOOGLE_API_KEY_TEMPLATE_ID,
                "extracted-results": [],
            },
            False,
        ),
        (
            {
                "template-id": agent_nuclei.GOOGLE_API_KEY_TEMPLATE_ID,
                "extracted-results": ["not-a-google-key"],
                "url": "https://host/path",
            },
            False,
        ),
        (
            {
                "template-id": agent_nuclei.GOOGLE_API_KEY_TEMPLATE_ID,
                "extracted-results": ["AIzaSyBOti4mM-6x9WDnZIjIeyEU21OpBXqWBgw"],
                "url": "https://optimizationguide-pa.googleapis.com/v1:GetModels",
                "request": "GET /v1:GetModels?key=AIzaSyBOti4mM-6x9WDnZIjIeyEU21OpBXqWBgw HTTP/1.1",
            },
            True,
        ),
        (
            {
                "template-id": agent_nuclei.GOOGLE_API_KEY_TEMPLATE_ID,
                "extracted-results": [
                    "AIzaSyBOti4mM-6x9WDnZIjIeyEU21OpBXqWBgw",
                    "AIzaSyOtherKey0000000000000000000000000",
                ],
                "request": "GET /v1:GetModels?key=AIzaSyBOti4mM-6x9WDnZIjIeyEU21OpBXqWBgw HTTP/1.1",
            },
            False,
        ),
        (
            {
                "template-id": agent_nuclei.GOOGLE_API_KEY_TEMPLATE_ID,
                "extracted-results": ["AIzaSyBOti4mM-6x9WDnZIjIeyEU21OpBXqWBgw"],
                "request": "GET /v1:GetModels?other=1 HTTP/1.1",
            },
            False,
        ),
        (
            {
                "template-id": agent_nuclei.GOOGLE_API_KEY_TEMPLATE_ID,
                "extracted-results": [123],
                "request": "GET /v1:GetModels?key=123 HTTP/1.1",
            },
            False,
        ),
    ],
    ids=[
        "different-template-id",
        "missing-extracted-results",
        "empty-extracted-results",
        "not-a-google-key",
        "key-in-request-query-param",
        "mixed-extracted-keys",
        "key-not-in-request-url",
        "non-string-extracted-result",
    ],
)
def testIsGoogleApiKeyRequestUrlParamFp_whenConservativeBranches_returnsExpected(
    nuclei_data_dict: dict[str, Any], expected: bool
) -> None:
    """The predicate suppresses only a google-api-key finding whose every extracted key is a
    `key=` query parameter of the request URL; any other template, a key not present in the
    request URL or a non-string extracted result must stay reportable."""
    assert (
        agent_nuclei._is_google_api_key_request_url_param_fp(nuclei_data_dict)
        is expected
    )


@mock.patch(
    "agent.agent_nuclei.OUTPUT_PATH",
    "./tests/result_nuclei_langfuse_panel_health_fp.json",
)
def testAgentNuclei_whenLangfusePanelMatchesGenericHealthJson_shouldNotReport(
    scan_message: message.Message,
    nuclei_agent_no_url_scope: agent_nuclei.AgentNuclei,
    mocker: plugin.MockerFixture,
) -> None:
    """The upstream `langfuse-panel` template's third matcher fires on any 200 application/json
    response whose body contains `"status":"OK"` and `"version"`, a generic service health-check
    signature. A Lokalise OTA health document carries it without any genuine Langfuse marker,
    so the detected-panel claim is not supported and the finding must not be reported."""
    mocker.patch("subprocess.run", return_value=None)
    mock_report_vulnerability = mocker.patch(
        "agent.agent_nuclei.AgentNuclei.report_vulnerability", return_value=None
    )

    nuclei_agent_no_url_scope.process(scan_message)

    mock_report_vulnerability.assert_not_called()


@mock.patch(
    "agent.agent_nuclei.OUTPUT_PATH",
    "./tests/result_nuclei_langfuse_panel_real.json",
)
def testAgentNuclei_whenLangfusePanelMatchesGenuineUi_shouldReport(
    scan_message: message.Message,
    nuclei_agent_no_url_scope: agent_nuclei.AgentNuclei,
    mocker: plugin.MockerFixture,
) -> None:
    """A genuine Langfuse panel page carries the `<title>Langfuse</title>` marker and must still
    be reported: the health-check-JSON suppression only covers the bare generic signature."""
    mocker.patch("subprocess.run", return_value=None)
    mock_report_vulnerability = mocker.patch(
        "agent.agent_nuclei.AgentNuclei.report_vulnerability", return_value=None
    )

    nuclei_agent_no_url_scope.process(scan_message)

    mock_report_vulnerability.assert_called_once()
    assert (
        "Langfuse Panel - Detect"
        in mock_report_vulnerability.call_args.kwargs["entry"].title
    )


@pytest.mark.parametrize(
    ("nuclei_data_dict", "expected"),
    [
        (
            {
                "template-id": "some-other-template",
                "response": "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n"
                '{"version":"1","status":"OK"}',
            },
            False,
        ),
        (
            {
                "template-id": agent_nuclei.LANGFUSE_PANEL_TEMPLATE_ID,
                "response": None,
            },
            False,
        ),
        (
            {
                "template-id": agent_nuclei.LANGFUSE_PANEL_TEMPLATE_ID,
                "response": "",
            },
            False,
        ),
        (
            {
                "template-id": agent_nuclei.LANGFUSE_PANEL_TEMPLATE_ID,
                "response": 123,
            },
            False,
        ),
        (
            {
                "template-id": agent_nuclei.LANGFUSE_PANEL_TEMPLATE_ID,
                "response": "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n"
                '{"version":"1","status":"OK"}',
            },
            False,
        ),
        (
            {
                "template-id": agent_nuclei.LANGFUSE_PANEL_TEMPLATE_ID,
                "response": "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n"
                '{"status":"OK"}',
            },
            False,
        ),
        (
            {
                "template-id": agent_nuclei.LANGFUSE_PANEL_TEMPLATE_ID,
                "response": "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n"
                '{"version":"1"}',
            },
            False,
        ),
        (
            {
                "template-id": agent_nuclei.LANGFUSE_PANEL_TEMPLATE_ID,
                "response": "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n"
                "<!DOCTYPE html><html><head><title>Langfuse</title></head></html>",
            },
            False,
        ),
        (
            {
                "template-id": agent_nuclei.LANGFUSE_PANEL_TEMPLATE_ID,
                "response": "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
                "X-Langfuse-Sdk-Server-Version: 3.0.0\r\n\r\n"
                '{"version":"1","status":"OK"}',
            },
            False,
        ),
        (
            {
                "template-id": agent_nuclei.LANGFUSE_PANEL_TEMPLATE_ID,
                "response": "HTTP/1.1 200 OK\r\nContent-Type: application/json; charset=utf-8\r\n"
                "\r\n"
                '{"version":"472@2026-12-04T10:17:44Z","gitCommitSha":"cd2912b",'
                '"status":"OK","checks":{"redis":"HEALTHY"},"heartbeat":"HEALTHY"}',
            },
            True,
        ),
    ],
    ids=[
        "different-template-id",
        "missing-response",
        "empty-response",
        "non-string-response",
        "non-json-content-type",
        "missing-version",
        "missing-status-ok",
        "langfuse-title-marker",
        "langfuse-sdk-header-marker",
        "generic-health-check-signature",
    ],
)
def testIsLangfusePanelHealthJsonFp_whenConservativeBranches_returnsExpected(
    nuclei_data_dict: dict[str, Any], expected: bool
) -> None:
    """The predicate suppresses only a response that carries the bare health-check signature
    and no genuine Langfuse marker; a response with a `<title>langfuse` body or an
    `x-langfuse-` header, a non-JSON content type, an incomplete signature or a malformed
    event must stay reportable."""
    assert agent_nuclei._is_langfuse_panel_health_json_fp(nuclei_data_dict) is expected


@mock.patch(
    "agent.agent_nuclei.OUTPUT_PATH",
    "./tests/result_nuclei_microsoft_iis_version_cloudflare_fp.json",
)
def testAgentNuclei_whenMicrosoftIisVersionMatchesCloudflareHeader_shouldNotReport(
    scan_message: message.Message,
    nuclei_agent_no_url_scope: agent_nuclei.AgentNuclei,
    mocker: plugin.MockerFixture,
) -> None:
    """The upstream `microsoft-iis-version` template matches the word `IIS` anywhere in the
    response header block. A Cloudflare response carries `Server: cloudflare` and a `__cf_bm`
    cookie value containing `pIISg`, which matches the word matcher although no IIS is present,
    so the finding must not be reported."""
    mocker.patch("subprocess.run", return_value=None)
    mock_report_vulnerability = mocker.patch(
        "agent.agent_nuclei.AgentNuclei.report_vulnerability", return_value=None
    )

    nuclei_agent_no_url_scope.process(scan_message)

    mock_report_vulnerability.assert_not_called()


@mock.patch(
    "agent.agent_nuclei.OUTPUT_PATH",
    "./tests/result_nuclei_microsoft_iis_version_real.json",
)
def testAgentNuclei_whenMicrosoftIisVersionMatchesIisServerHeader_shouldReport(
    scan_message: message.Message,
    nuclei_agent_no_url_scope: agent_nuclei.AgentNuclei,
    mocker: plugin.MockerFixture,
) -> None:
    """A genuine IIS response carries an IIS marker in its `Server` header (e.g.
    `Server: Microsoft-IIS/10.0`) and must still be reported: the suppression only covers a
    present `Server` header that carries no IIS marker."""
    mocker.patch("subprocess.run", return_value=None)
    mock_report_vulnerability = mocker.patch(
        "agent.agent_nuclei.AgentNuclei.report_vulnerability", return_value=None
    )

    nuclei_agent_no_url_scope.process(scan_message)

    mock_report_vulnerability.assert_called_once()
    assert (
        "Microsoft IIS version detect"
        in mock_report_vulnerability.call_args.kwargs["entry"].title
    )


@pytest.mark.parametrize(
    ("nuclei_data_dict", "expected"),
    [
        (
            {
                "template-id": "some-other-template",
                "response": "HTTP/1.1 301 Moved Permanently\r\nServer: cloudflare\r\n\r\n",
            },
            False,
        ),
        (
            {
                "template-id": agent_nuclei.MICROSOFT_IIS_VERSION_TEMPLATE_ID,
                "response": None,
            },
            False,
        ),
        (
            {
                "template-id": agent_nuclei.MICROSOFT_IIS_VERSION_TEMPLATE_ID,
                "response": "",
            },
            False,
        ),
        (
            {
                "template-id": agent_nuclei.MICROSOFT_IIS_VERSION_TEMPLATE_ID,
                "response": 123,
            },
            False,
        ),
        (
            {
                "template-id": agent_nuclei.MICROSOFT_IIS_VERSION_TEMPLATE_ID,
                "response": "HTTP/1.1 301 Moved Permanently\r\n"
                "Set-Cookie: __cf_bm=abc_pIISg_def\r\n\r\n",
            },
            False,
        ),
        (
            {
                "template-id": agent_nuclei.MICROSOFT_IIS_VERSION_TEMPLATE_ID,
                "response": "HTTP/1.1 301 Moved Permanently\r\n"
                "Server: cloudflare\r\n"
                "Set-Cookie: __cf_bm=abc_pIISg_def\r\n\r\n",
            },
            True,
        ),
        (
            {
                "template-id": agent_nuclei.MICROSOFT_IIS_VERSION_TEMPLATE_ID,
                "response": "HTTP/1.1 200 OK\r\nServer: Microsoft-IIS/10.0\r\n\r\n",
            },
            False,
        ),
        (
            {
                "template-id": agent_nuclei.MICROSOFT_IIS_VERSION_TEMPLATE_ID,
                "response": "HTTP/1.1 200 OK\r\nServer: microsoft-iis/8.5\r\n\r\n",
            },
            False,
        ),
    ],
    ids=[
        "different-template-id",
        "missing-response",
        "empty-response",
        "non-string-response",
        "missing-server-header",
        "cloudflare-server-header",
        "iis-server-header",
        "lowercase-iis-server-header",
    ],
)
def testIsMicrosoftIisVersionHeaderFalsePositive_whenConservativeBranches_returnsExpected(
    nuclei_data_dict: dict[str, Any], expected: bool
) -> None:
    """The predicate suppresses only a response whose `Server` header is present and carries no
    IIS marker; a genuine IIS header, a missing Server header or a malformed event must stay
    reportable."""
    assert (
        agent_nuclei._is_microsoft_iis_version_header_false_positive(nuclei_data_dict)
        is expected
    )


def testWriteSystemResolvers_whenResolvConfHasNameservers_writesIpv4OnesOnce(
    tmp_path: pathlib.Path,
) -> None:
    """Test the IPv4 nameservers are written in nuclei's format, without duplicates,
    IPv6 entries, comments or options."""
    resolv_conf = tmp_path / "resolv.conf"
    resolv_conf.write_text(
        "# generated by Docker\n"
        "nameserver 127.0.0.11\n"
        "nameserver fd00::1\n"
        "nameserver 10.0.0.2\n"
        "nameserver 127.0.0.11\n"
        "nameserver not-an-ip\n"
        "options ndots:0\n"
    )
    resolvers_file = tmp_path / "resolvers.txt"

    result = agent_nuclei.write_system_resolvers(resolv_conf, resolvers_file)

    assert result == str(resolvers_file)
    assert resolvers_file.read_text() == "127.0.0.11:53\n10.0.0.2:53\n"


@pytest.mark.parametrize(
    "content", [None, "", "options ndots:0\n", "nameserver fd00::1\n"]
)
def testWriteSystemResolvers_whenNoIpv4Nameserver_returnsNone(
    tmp_path: pathlib.Path, content: str | None
) -> None:
    """Test a missing resolv.conf or one without an IPv4 nameserver keeps nuclei's
    default resolvers."""
    resolv_conf = tmp_path / "resolv.conf"
    if content is not None:
        resolv_conf.write_text(content)
    resolvers_file = tmp_path / "resolvers.txt"

    assert agent_nuclei.write_system_resolvers(resolv_conf, resolvers_file) is None
    assert resolvers_file.exists() is False


def testRunCommand_whenSystemResolversExist_passesThemToNuclei(
    nuclei_agent_args: agent_nuclei.AgentNuclei,
    mocker: plugin.MockerFixture,
) -> None:
    """Test nuclei gets the container's resolvers, so its DNS templates don't query
    public resolvers directly."""
    mocker.patch.object(
        agent_nuclei, "write_system_resolvers", return_value="/tmp/nuclei_resolvers.txt"
    )
    run_mock = mocker.patch("subprocess.run")

    nuclei_agent_args._run_command(["example.com"])

    command = run_mock.call_args.args[0]
    resolvers_index = command.index("-r")
    assert command[resolvers_index + 1] == "/tmp/nuclei_resolvers.txt"


@pytest.mark.parametrize(
    "url",
    ["https://[::1]/a", "https://user:pw@example.com/a"],
)
@mock.patch("agent.agent_nuclei.OUTPUT_PATH", "./tests/result_nuclei_empty.json")
def testAgentNuclei_whenLinkHasUserinfoOrIpv6Host_runsScanWithoutRaising(
    url: str,
    nuclei_agent_no_url_scope: agent_nuclei.AgentNuclei,
    mocker: plugin.MockerFixture,
) -> None:
    """Test a link with userinfo or an IPv6 host is processed instead of raising."""
    run_mock = mocker.patch("subprocess.run", return_value=None)
    link_message = message.Message.from_data(
        "v3.asset.link", data={"url": url, "method": "GET"}
    )

    nuclei_agent_no_url_scope.process(link_message)

    run_mock.assert_called()


@pytest.mark.parametrize(
    ("url", "expected_key"),
    [
        ("https://[::1]/a", "https_::1_443"),
        ("https://user:pw@example.com/a", "https_example.com_443"),
    ],
)
@mock.patch("agent.agent_nuclei.OUTPUT_PATH", "./tests/result_nuclei_empty.json")
def testAgentNuclei_whenLinkHasUserinfoOrIpv6Host_persistsHostAndPortKey(
    url: str,
    expected_key: str,
    nuclei_agent_no_url_scope: agent_nuclei.AgentNuclei,
    agent_persist_mock: dict[str | bytes, str | bytes],
    mocker: plugin.MockerFixture,
) -> None:
    """Test the persisted dedup key holds the bare host and the resolved port."""
    mocker.patch("subprocess.run", return_value=None)
    link_message = message.Message.from_data(
        "v3.asset.link", data={"url": url, "method": "GET"}
    )

    nuclei_agent_no_url_scope.process(link_message)

    stored_keys = set(agent_persist_mock["agent_nuclei_asset"])
    assert stored_keys == {expected_key}


@mock.patch("agent.agent_nuclei.OUTPUT_PATH", "./tests/result_nuclei_empty.json")
def testAgentNuclei_whenUserinfoLinkThenPlainLinkOnSameHost_runsOneScan(
    nuclei_agent_no_url_scope: agent_nuclei.AgentNuclei,
    mocker: plugin.MockerFixture,
) -> None:
    """Test a link with userinfo and a plain link on the same host share one scan."""
    run_mock = mocker.patch("subprocess.run", return_value=None)
    userinfo_message = message.Message.from_data(
        "v3.asset.link", data={"url": "https://user:pw@example.com/a", "method": "GET"}
    )
    plain_message = message.Message.from_data(
        "v3.asset.link", data={"url": "https://example.com/", "method": "GET"}
    )

    nuclei_agent_no_url_scope.process(userinfo_message)
    calls_after_first = run_mock.call_count
    nuclei_agent_no_url_scope.process(plain_message)

    assert calls_after_first > 0
    assert run_mock.call_count == calls_after_first


@pytest.mark.parametrize(
    "url",
    [
        "https://[::1/a",
        "https://[1.2.3.4]/",
        "https://example.com:bad/a",
        "https://example.com:0/",
        "https://user:pw@/a",
    ],
)
@mock.patch("agent.agent_nuclei.OUTPUT_PATH", "./tests/result_nuclei_empty.json")
def testAgentNuclei_whenLinkIsMalformed_skipsLinkAndKeepsHostKeyFree(
    url: str,
    nuclei_agent_no_url_scope: agent_nuclei.AgentNuclei,
    agent_persist_mock: dict[str | bytes, str | bytes],
    mocker: plugin.MockerFixture,
) -> None:
    """Test a malformed link is skipped without scanning or persisting a dedup key."""
    run_mock = mocker.patch("subprocess.run", return_value=None)
    link_message = message.Message.from_data(
        "v3.asset.link", data={"url": url, "method": "GET"}
    )

    nuclei_agent_no_url_scope.process(link_message)

    run_mock.assert_not_called()
    assert len(agent_persist_mock) == 0


@mock.patch("agent.agent_nuclei.OUTPUT_PATH", "./tests/result_nuclei_empty.json")
def testAgentNuclei_whenBadPortLinkThenPlainLinkOnSameHost_scansPlainLink(
    nuclei_agent_no_url_scope: agent_nuclei.AgentNuclei,
    agent_persist_mock: dict[str | bytes, str | bytes],
    mocker: plugin.MockerFixture,
) -> None:
    """Test a bad port link does not suppress the plain link on the same host."""
    run_mock = mocker.patch("subprocess.run", return_value=None)
    bad_port_message = message.Message.from_data(
        "v3.asset.link", data={"url": "https://example.com:bad/a", "method": "GET"}
    )
    plain_message = message.Message.from_data(
        "v3.asset.link", data={"url": "https://example.com/", "method": "GET"}
    )

    nuclei_agent_no_url_scope.process(bad_port_message)
    nuclei_agent_no_url_scope.process(plain_message)

    assert run_mock.call_count == 1
    command = run_mock.call_args.args[0]
    assert command[command.index("-u") + 1] == "https://example.com/"
    assert set(agent_persist_mock["agent_nuclei_asset"]) == {"https_example.com_443"}


@mock.patch(
    "agent.agent_nuclei.OUTPUT_PATH",
    "./tests/result_nuclei_ms_front_page_sharepoint_fp.json",
)
def testAgentNuclei_whenFrontPageMisconfigMatchesSharePoint_shouldNotReport(
    scan_message: message.Message,
    nuclei_agent_no_url_scope: agent_nuclei.AgentNuclei,
    mocker: plugin.MockerFixture,
) -> None:
    """A standard SharePoint `_vti_inf.html` response is a vendor-maintained platform page,
    not an old-IIS FrontPage Server Extensions exposure, and the finding must not be reported."""
    mocker.patch("subprocess.run", return_value=None)
    mock_report_vulnerability = mocker.patch(
        "agent.agent_nuclei.AgentNuclei.report_vulnerability", return_value=None
    )

    nuclei_agent_no_url_scope.process(scan_message)

    mock_report_vulnerability.assert_not_called()


@mock.patch(
    "agent.agent_nuclei.OUTPUT_PATH",
    "./tests/result_nuclei_ms_front_page_iis.json",
)
def testAgentNuclei_whenFrontPageMisconfigMatchesOldIis_shouldReport(
    scan_message: message.Message,
    nuclei_agent_no_url_scope: agent_nuclei.AgentNuclei,
    mocker: plugin.MockerFixture,
) -> None:
    """A legacy IIS FrontPage Server Extensions response without the SharePoint platform
    header is a genuine exposure and must still be reported."""
    mocker.patch("subprocess.run", return_value=None)
    mock_report_vulnerability = mocker.patch(
        "agent.agent_nuclei.AgentNuclei.report_vulnerability", return_value=None
    )

    nuclei_agent_no_url_scope.process(scan_message)

    mock_report_vulnerability.assert_called_once()
    assert (
        "Microsoft FrontPage Configuration - Exposure"
        in mock_report_vulnerability.call_args.kwargs["entry"].title
    )


@pytest.mark.parametrize(
    ("nuclei_data_dict", "expected"),
    [
        (
            {
                "template-id": "some-other-template",
                "response": "HTTP/1.1 200 OK\r\n"
                "MicrosoftSharePointTeamServices: 16.0.0.28002\r\n\r\nFPVersion=1",
            },
            False,
        ),
        (
            {
                "template-id": agent_nuclei.FRONT_PAGE_MISCONFIG_TEMPLATE_ID,
                "response": None,
            },
            False,
        ),
        (
            {
                "template-id": agent_nuclei.FRONT_PAGE_MISCONFIG_TEMPLATE_ID,
                "response": "",
            },
            False,
        ),
        (
            {
                "template-id": agent_nuclei.FRONT_PAGE_MISCONFIG_TEMPLATE_ID,
                "response": 123,
            },
            False,
        ),
        (
            {
                "template-id": agent_nuclei.FRONT_PAGE_MISCONFIG_TEMPLATE_ID,
                "response": "HTTP/1.1 200 OK\r\nServer: Microsoft-IIS/5.0\r\n\r\n"
                'FPVersion="5.0.2.2623"',
            },
            False,
        ),
        (
            {
                "template-id": agent_nuclei.FRONT_PAGE_MISCONFIG_TEMPLATE_ID,
                "response": "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n"
                "MicrosoftSharePointTeamServices: 16.0.0.28002\r\n"
                'FPVersion="16.00.0.000"',
            },
            False,
        ),
        (
            {
                "template-id": agent_nuclei.FRONT_PAGE_MISCONFIG_TEMPLATE_ID,
                "response": "HTTP/1.1 200 OK\r\n"
                "MicrosoftSharePointTeamServices: 16.0.0.28002\r\n\r\n"
                '<!-- FrontPage Configuration Information\nFPVersion="16.00.0.000"\n-->',
            },
            True,
        ),
        (
            {
                "template-id": agent_nuclei.FRONT_PAGE_MISCONFIG_TEMPLATE_ID,
                "response": "HTTP/1.1 200 OK\r\n"
                "microsoftsharepointteamservices: 16.0.0.28002\r\n\r\n"
                'FPVersion="16.00.0.000"',
            },
            True,
        ),
    ],
    ids=[
        "different-template-id",
        "missing-response",
        "empty-response",
        "non-string-response",
        "old-iis-no-sharepoint-header",
        "sharepoint-header-in-body-only",
        "sharepoint-platform-header",
        "sharepoint-platform-header-case-insensitive",
    ],
)
def testIsFrontPageMisconfigSharepointFp_whenConservativeBranches_returnsExpected(
    nuclei_data_dict: dict[str, Any], expected: bool
) -> None:
    """The predicate suppresses only an ms-front-page-misconfig event whose response headers
    carry MicrosoftSharePointTeamServices; another template, a missing/non-string response,
    a legacy IIS response or the header appearing only in the body must stay reportable."""
    assert (
        agent_nuclei._is_front_page_misconfig_sharepoint_fp(nuclei_data_dict)
        is expected
    )


@mock.patch(
    "agent.agent_nuclei.OUTPUT_PATH",
    "./tests/result_nuclei_xss_deprecated_header_blocking_fp.json",
)
def testAgentNuclei_whenXssDeprecatedHeaderMatchesLegacyBlockingHeader_shouldNotReport(
    scan_message: message.Message,
    nuclei_agent_no_url_scope: agent_nuclei.AgentNuclei,
    mocker: plugin.MockerFixture,
) -> None:
    """The legacy blocking `X-XSS-Protection: 1; mode=block` value is ignored by modern
    browsers and does not enable filtering-based XSS, so the finding must not be reported."""
    mocker.patch("subprocess.run", return_value=None)
    mock_report_vulnerability = mocker.patch(
        "agent.agent_nuclei.AgentNuclei.report_vulnerability", return_value=None
    )

    nuclei_agent_no_url_scope.process(scan_message)

    mock_report_vulnerability.assert_not_called()


@mock.patch(
    "agent.agent_nuclei.OUTPUT_PATH",
    "./tests/result_nuclei_xss_deprecated_header_filtering.json",
)
def testAgentNuclei_whenXssDeprecatedHeaderMatchesFilteringHeader_shouldReport(
    scan_message: message.Message,
    nuclei_agent_no_url_scope: agent_nuclei.AgentNuclei,
    mocker: plugin.MockerFixture,
) -> None:
    """A filtering-mode `X-XSS-Protection: 1; mode=filter` response is not the legacy
    blocking value and must still be reported."""
    mocker.patch("subprocess.run", return_value=None)
    mock_report_vulnerability = mocker.patch(
        "agent.agent_nuclei.AgentNuclei.report_vulnerability", return_value=None
    )

    nuclei_agent_no_url_scope.process(scan_message)

    mock_report_vulnerability.assert_called_once()
    assert (
        "XSS-Protection Header - Cross-Site Scripting"
        in mock_report_vulnerability.call_args.kwargs["entry"].title
    )


@pytest.mark.parametrize(
    ("nuclei_data_dict", "expected"),
    [
        (
            {
                "template-id": "some-other-template",
                "response": "HTTP/1.1 200 OK\r\nX-XSS-Protection: 1; mode=block\r\n\r\n",
            },
            False,
        ),
        (
            {
                "template-id": agent_nuclei.XSS_DEPRECATED_HEADER_TEMPLATE_ID,
                "response": None,
            },
            False,
        ),
        (
            {
                "template-id": agent_nuclei.XSS_DEPRECATED_HEADER_TEMPLATE_ID,
                "response": "",
            },
            False,
        ),
        (
            {
                "template-id": agent_nuclei.XSS_DEPRECATED_HEADER_TEMPLATE_ID,
                "response": 123,
            },
            False,
        ),
        (
            {
                "template-id": agent_nuclei.XSS_DEPRECATED_HEADER_TEMPLATE_ID,
                "response": "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n"
                "X-XSS-Protection: 1; mode=block",
            },
            False,
        ),
        (
            {
                "template-id": agent_nuclei.XSS_DEPRECATED_HEADER_TEMPLATE_ID,
                "response": "HTTP/1.1 200 OK\r\n\r\nX-XSS-Protection: 1; mode=block",
            },
            False,
        ),
        (
            {
                "template-id": agent_nuclei.XSS_DEPRECATED_HEADER_TEMPLATE_ID,
                "response": "HTTP/1.1 200 OK\r\nX-XSS-Protection: 0\r\n\r\n",
            },
            False,
        ),
        (
            {
                "template-id": agent_nuclei.XSS_DEPRECATED_HEADER_TEMPLATE_ID,
                "response": "HTTP/1.1 200 OK\r\nX-XSS-Protection: 1\r\n\r\n",
            },
            False,
        ),
        (
            {
                "template-id": agent_nuclei.XSS_DEPRECATED_HEADER_TEMPLATE_ID,
                "response": "HTTP/1.1 200 OK\r\nX-XSS-Protection: 1; mode=filter\r\n\r\n",
            },
            False,
        ),
        (
            {
                "template-id": agent_nuclei.XSS_DEPRECATED_HEADER_TEMPLATE_ID,
                "response": "HTTP/1.1 200 OK\r\nX-XSS-Protection: 1; mode=block; report=x\r\n\r\n",
            },
            False,
        ),
        (
            {
                "template-id": agent_nuclei.XSS_DEPRECATED_HEADER_TEMPLATE_ID,
                "response": "HTTP/1.1 200 OK\r\nContent-Type: image/png\r\n\r\n",
            },
            False,
        ),
        (
            {
                "template-id": agent_nuclei.XSS_DEPRECATED_HEADER_TEMPLATE_ID,
                "response": "HTTP/1.1 200 OK\r\nX-Xss-Protection: 1; mode=block\r\n\r\n",
            },
            True,
        ),
        (
            {
                "template-id": agent_nuclei.XSS_DEPRECATED_HEADER_TEMPLATE_ID,
                "response": "HTTP/1.1 200 OK\r\nX-XSS-PROTECTION: 1 ; MODE=BLOCK\r\n\r\n",
            },
            True,
        ),
    ],
    ids=[
        "different-template-id",
        "missing-response",
        "empty-response",
        "non-string-response",
        "blocking-header-in-body-only",
        "missing-header",
        "header-disabled",
        "filtering-default",
        "filtering-mode",
        "blocking-with-extra-directive",
        "missing-header-other-content-type",
        "legacy-blocking-header",
        "legacy-blocking-header-case-and-whitespace-insensitive",
    ],
)
def testIsXssDeprecatedHeaderBlockingFp_whenConservativeBranches_returnsExpected(
    nuclei_data_dict: dict[str, Any], expected: bool
) -> None:
    """The predicate suppresses only an xss-deprecated-header event whose response carries the
    legacy `1; mode=block` header value; another template, a missing/non-string response,
    filtering/non-blocking values, extra directives or the header appearing only in the body
    must stay reportable."""
    assert (
        agent_nuclei._is_xss_deprecated_header_blocking_fp(nuclei_data_dict) is expected
    )


@mock.patch(
    "agent.agent_nuclei.OUTPUT_PATH",
    "./tests/result_nuclei_robots_txt_allow_all_fp.json",
)
def testAgentNuclei_whenRobotsTxtEndpointMatchesAllowAllRobotsTxt_shouldNotReport(
    scan_message: message.Message,
    nuclei_agent_no_url_scope: agent_nuclei.AgentNuclei,
    mocker: plugin.MockerFixture,
) -> None:
    """An allow-all robots.txt (`User-agent: *` followed by an empty `Disallow:`) matches the
    upstream robots-txt-endpoint template without extracting any endpoint, so the finding must not
    be reported."""
    mocker.patch("subprocess.run", return_value=None)
    mock_report_vulnerability = mocker.patch(
        "agent.agent_nuclei.AgentNuclei.report_vulnerability", return_value=None
    )

    nuclei_agent_no_url_scope.process(scan_message)

    mock_report_vulnerability.assert_not_called()


@mock.patch(
    "agent.agent_nuclei.OUTPUT_PATH",
    "./tests/result_nuclei_robots_txt_endpoint.json",
)
def testAgentNuclei_whenRobotsTxtEndpointExtractsEndpoints_shouldReport(
    scan_message: message.Message,
    nuclei_agent_no_url_scope: agent_nuclei.AgentNuclei,
    mocker: plugin.MockerFixture,
) -> None:
    """A robots.txt whose Allow/Disallow lines yield endpoint paths must still be reported: the
    suppression only covers a match with no extracted endpoint."""
    mocker.patch("subprocess.run", return_value=None)
    mock_report_vulnerability = mocker.patch(
        "agent.agent_nuclei.AgentNuclei.report_vulnerability", return_value=None
    )

    nuclei_agent_no_url_scope.process(scan_message)

    mock_report_vulnerability.assert_called_once()
    assert (
        "robots.txt endpoint prober"
        in mock_report_vulnerability.call_args.kwargs["entry"].title
    )


@pytest.mark.parametrize(
    ("nuclei_data_dict", "expected"),
    [
        (
            {
                "template-id": "some-other-template",
            },
            False,
        ),
        (
            {
                "template-id": agent_nuclei.ROBOTS_TXT_ENDPOINT_TEMPLATE_ID,
            },
            True,
        ),
        (
            {
                "template-id": agent_nuclei.ROBOTS_TXT_ENDPOINT_TEMPLATE_ID,
                "extracted-results": None,
            },
            True,
        ),
        (
            {
                "template-id": agent_nuclei.ROBOTS_TXT_ENDPOINT_TEMPLATE_ID,
                "extracted-results": [],
            },
            True,
        ),
        (
            {
                "template-id": agent_nuclei.ROBOTS_TXT_ENDPOINT_TEMPLATE_ID,
                "extracted-results": "/admin",
            },
            False,
        ),
        (
            {
                "template-id": agent_nuclei.ROBOTS_TXT_ENDPOINT_TEMPLATE_ID,
                "extracted-results": ["/admin"],
            },
            False,
        ),
        (
            {
                "template-id": agent_nuclei.ROBOTS_TXT_ENDPOINT_TEMPLATE_ID,
                "extracted-results": ["/admin", "/public"],
            },
            False,
        ),
    ],
    ids=[
        "different-template-id",
        "missing-extracted-results",
        "none-extracted-results",
        "empty-extracted-results",
        "non-list-extracted-results",
        "single-extracted-endpoint",
        "multiple-extracted-endpoints",
    ],
)
def testIsRobotsTxtEndpointNoEndpointsFp_whenConservativeBranches_returnsExpected(
    nuclei_data_dict: dict[str, Any], expected: bool
) -> None:
    """The predicate suppresses only a robots-txt-endpoint event that extracted no endpoint; a
    different template, a non-list value or any extracted endpoint must stay reportable."""
    assert (
        agent_nuclei._is_robots_txt_endpoint_no_endpoints_fp(nuclei_data_dict)
        is expected
    )


@mock.patch(
    "agent.agent_nuclei.OUTPUT_PATH",
    "./tests/result_nuclei_cpanel_backup_exclude_ip_echo_fp.json",
)
def testAgentNuclei_whenCpanelBackupExcludeMatchesIpEcho_shouldNotReport(
    scan_message: message.Message,
    nuclei_agent_no_url_scope: agent_nuclei.AgentNuclei,
    mocker: plugin.MockerFixture,
) -> None:
    """The upstream `cpanel-backup-exclude-exposure` template reports any 200 text/plain body
    longer than 10 bytes without HTML/JSON/XML markers. A catch-all host such as icanhazip.com
    answers every path with a plain-text IP echo, which satisfies those conditions without
    exposing any cpbackup-exclude.conf, so the finding must not be reported."""
    mocker.patch("subprocess.run", return_value=None)
    mock_report_vulnerability = mocker.patch(
        "agent.agent_nuclei.AgentNuclei.report_vulnerability", return_value=None
    )

    nuclei_agent_no_url_scope.process(scan_message)

    mock_report_vulnerability.assert_not_called()


@mock.patch(
    "agent.agent_nuclei.OUTPUT_PATH",
    "./tests/result_nuclei_cpanel_backup_exclude_config.json",
)
def testAgentNuclei_whenCpanelBackupExcludeMatchesConfig_shouldReport(
    scan_message: message.Message,
    nuclei_agent_no_url_scope: agent_nuclei.AgentNuclei,
    mocker: plugin.MockerFixture,
) -> None:
    """A genuine cpbackup-exclude.conf response is a plain-text list of filesystem paths and
    must still be reported: the suppression only covers a response body that is a single IP
    address."""
    mocker.patch("subprocess.run", return_value=None)
    mock_report_vulnerability = mocker.patch(
        "agent.agent_nuclei.AgentNuclei.report_vulnerability", return_value=None
    )

    nuclei_agent_no_url_scope.process(scan_message)

    mock_report_vulnerability.assert_called_once()
    assert (
        "cPanel Backup Exclusion Configuration - Exposure"
        in mock_report_vulnerability.call_args.kwargs["entry"].title
    )


@pytest.mark.parametrize(
    ("nuclei_data_dict", "expected"),
    [
        (
            {
                "template-id": "some-other-template",
                "response": "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n"
                "31.220.87.184\n",
            },
            False,
        ),
        (
            {
                "template-id": agent_nuclei.CPANEL_BACKUP_EXCLUDE_TEMPLATE_ID,
                "response": None,
            },
            False,
        ),
        (
            {
                "template-id": agent_nuclei.CPANEL_BACKUP_EXCLUDE_TEMPLATE_ID,
                "response": "",
            },
            False,
        ),
        (
            {
                "template-id": agent_nuclei.CPANEL_BACKUP_EXCLUDE_TEMPLATE_ID,
                "response": 123,
            },
            False,
        ),
        (
            {
                "template-id": agent_nuclei.CPANEL_BACKUP_EXCLUDE_TEMPLATE_ID,
                "response": "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n"
                "31.220.87.184\n",
            },
            False,
        ),
        (
            {
                "template-id": agent_nuclei.CPANEL_BACKUP_EXCLUDE_TEMPLATE_ID,
                "response": "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n",
            },
            False,
        ),
        (
            {
                "template-id": agent_nuclei.CPANEL_BACKUP_EXCLUDE_TEMPLATE_ID,
                "response": "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n"
                "/home/example/public_html/cache\n",
            },
            False,
        ),
        (
            {
                "template-id": agent_nuclei.CPANEL_BACKUP_EXCLUDE_TEMPLATE_ID,
                "response": "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n"
                "31.220.87.184\n",
            },
            True,
        ),
        (
            {
                "template-id": agent_nuclei.CPANEL_BACKUP_EXCLUDE_TEMPLATE_ID,
                "response": "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n"
                "2001:db8::1\n",
            },
            True,
        ),
    ],
    ids=[
        "different-template-id",
        "missing-response",
        "empty-response",
        "non-string-response",
        "missing-header-separator",
        "empty-body",
        "path-list-config",
        "ipv4-echo",
        "ipv6-echo",
    ],
)
def testIsCpanelBackupExcludeIpEchoFp_whenConservativeBranches_returnsExpected(
    nuclei_data_dict: dict[str, Any], expected: bool
) -> None:
    """The predicate suppresses only a cpanel-backup-exclude-exposure event whose response body
    is a single IP address; another template, a missing/non-string response, a malformed
    response, a path-list config or a different body must stay reportable."""
    assert (
        agent_nuclei._is_cpanel_backup_exclude_ip_echo_fp(nuclei_data_dict) is expected
    )


@mock.patch(
    "agent.agent_nuclei.OUTPUT_PATH",
    "./tests/result_nuclei_hotjar_rum_commented_out_fp.json",
)
def testAgentNuclei_whenHotjarRumDetectMatchesCommentedOutSnippet_shouldNotReport(
    scan_message: message.Message,
    nuclei_agent_no_url_scope: agent_nuclei.AgentNuclei,
    mocker: plugin.MockerFixture,
) -> None:
    """The upstream `hotjar-rum-detect` template matches Hotjar tracking-code markers inside
    HTML comments too. An admin-template page's commented-out example snippet is not executed
    by the browser and does not mean the site runs Hotjar RUM, so the finding must not be
    reported."""
    mocker.patch("subprocess.run", return_value=None)
    mock_report_vulnerability = mocker.patch(
        "agent.agent_nuclei.AgentNuclei.report_vulnerability", return_value=None
    )

    nuclei_agent_no_url_scope.process(scan_message)

    mock_report_vulnerability.assert_not_called()


@mock.patch(
    "agent.agent_nuclei.OUTPUT_PATH",
    "./tests/result_nuclei_hotjar_rum.json",
)
def testAgentNuclei_whenHotjarRumDetectMatchesActiveSnippet_shouldReport(
    scan_message: message.Message,
    nuclei_agent_no_url_scope: agent_nuclei.AgentNuclei,
    mocker: plugin.MockerFixture,
) -> None:
    """An active, uncommented Hotjar tracking snippet must still be reported: the suppression
    only covers a response whose Hotjar markers are all inside HTML comments."""
    mocker.patch("subprocess.run", return_value=None)
    mock_report_vulnerability = mocker.patch(
        "agent.agent_nuclei.AgentNuclei.report_vulnerability", return_value=None
    )

    nuclei_agent_no_url_scope.process(scan_message)

    mock_report_vulnerability.assert_called_once()
    assert (
        "Hotjar RUM - Detect"
        in mock_report_vulnerability.call_args.kwargs["entry"].title
    )


@pytest.mark.parametrize(
    ("nuclei_data_dict", "expected"),
    [
        (
            {
                "template-id": "some-other-template",
                "response": "HTTP/1.1 200 OK\r\n\r\n"
                "<!-- <script> h._hjSettings = { hjid: 1932330 };</script> -->",
            },
            False,
        ),
        (
            {
                "template-id": agent_nuclei.HOTJAR_RUM_DETECT_TEMPLATE_ID,
                "response": None,
            },
            False,
        ),
        (
            {
                "template-id": agent_nuclei.HOTJAR_RUM_DETECT_TEMPLATE_ID,
                "response": "",
            },
            False,
        ),
        (
            {
                "template-id": agent_nuclei.HOTJAR_RUM_DETECT_TEMPLATE_ID,
                "response": 123,
            },
            False,
        ),
        (
            {
                "template-id": agent_nuclei.HOTJAR_RUM_DETECT_TEMPLATE_ID,
                "response": "HTTP/1.1 200 OK\r\nContent-Type: text/html",
            },
            False,
        ),
        (
            {
                "template-id": agent_nuclei.HOTJAR_RUM_DETECT_TEMPLATE_ID,
                "response": "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n",
            },
            False,
        ),
        (
            {
                "template-id": agent_nuclei.HOTJAR_RUM_DETECT_TEMPLATE_ID,
                "response": "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n"
                "<html><body>hello</body></html>",
            },
            False,
        ),
        (
            {
                "template-id": agent_nuclei.HOTJAR_RUM_DETECT_TEMPLATE_ID,
                "response": "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n"
                "<!-- <script> h._hjSettings = { hjid: 1932330 }; </script> -->",
            },
            True,
        ),
        (
            {
                "template-id": agent_nuclei.HOTJAR_RUM_DETECT_TEMPLATE_ID,
                "response": "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n"
                '<!-- <script src="https://static.hotjar.com/c/hotjar-1.js"></script> -->',
            },
            True,
        ),
        (
            {
                "template-id": agent_nuclei.HOTJAR_RUM_DETECT_TEMPLATE_ID,
                "response": "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n"
                "<!-- <script> h._hjSettings = { hjid: 1932330 }; </script> -->\n"
                "<script> h._hjSettings = { hjid: 1234567 }; </script>",
            },
            False,
        ),
        (
            {
                "template-id": agent_nuclei.HOTJAR_RUM_DETECT_TEMPLATE_ID,
                "response": "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n"
                "<!-- <script> window.hj = window.hj || []; </script> -->",
            },
            True,
        ),
        (
            {
                "template-id": agent_nuclei.HOTJAR_RUM_DETECT_TEMPLATE_ID,
                "response": "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n"
                "<script> window.hj = window.hj || []; </script>",
            },
            False,
        ),
        (
            {
                "template-id": agent_nuclei.HOTJAR_RUM_DETECT_TEMPLATE_ID,
                "response": "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n"
                "<!-- unclosed comment h._hjSettings = { hjid: 1932330 }",
            },
            False,
        ),
        (
            {
                "template-id": agent_nuclei.HOTJAR_RUM_DETECT_TEMPLATE_ID,
                "response": "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n"
                "<script><!-- (function() { h._hjSettings = { hjid: 1932330 }; "
                "})(); //--></script>",
            },
            False,
        ),
        (
            {
                "template-id": agent_nuclei.HOTJAR_RUM_DETECT_TEMPLATE_ID,
                "response": "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n"
                "<SCRIPT><!-- window.hj = window.hj || []; //--></SCRIPT>",
            },
            False,
        ),
        (
            {
                "template-id": agent_nuclei.HOTJAR_RUM_DETECT_TEMPLATE_ID,
                "response": "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n"
                '<SCRIPT SRC="https://static.hotjar.com/c/hotjar-1.js"></SCRIPT>',
            },
            False,
        ),
        (
            {
                "template-id": agent_nuclei.HOTJAR_RUM_DETECT_TEMPLATE_ID,
                "response": "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n"
                "<!-- <script> h._hjSettings = { hjid: 1932330 }; </script> -->\n"
                '<SCRIPT SRC="https://static.hotjar.com/c/hotjar-1.js"></SCRIPT>',
            },
            False,
        ),
        (
            {
                "template-id": agent_nuclei.HOTJAR_RUM_DETECT_TEMPLATE_ID,
                "response": "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n"
                '<SCRIPT SRC="https://script.hotjar.com/c/hotjar-1.js"></SCRIPT>',
            },
            False,
        ),
    ],
    ids=[
        "different-template-id",
        "missing-response",
        "empty-response",
        "non-string-response",
        "missing-header-separator",
        "empty-body",
        "no-hotjar-marker",
        "commented-settings-marker",
        "commented-script-src",
        "commented-and-active-marker",
        "commented-window-hj",
        "active-window-hj",
        "unclosed-comment",
        "legacy-script-comment-wrapped-active-marker",
        "uppercase-legacy-script-comment-wrapped-active-marker",
        "uppercase-active-script-src",
        "uppercase-active-script-src-with-commented-example",
        "uppercase-active-script-domain-src",
    ],
)
def testIsHotjarRumDetectCommentedOutFp_whenConservativeBranches_returnsExpected(
    nuclei_data_dict: dict[str, Any], expected: bool
) -> None:
    """The predicate suppresses only a hotjar-rum-detect event whose Hotjar marker is present
    solely inside HTML comments outside raw-text script/style elements; another template,
    missing/empty/non-string response, malformed response, body without a Hotjar marker,
    active or legacy-script-comment-wrapped marker or unclosed comment must stay reportable."""
    assert (
        agent_nuclei._is_hotjar_rum_detect_commented_out_fp(nuclei_data_dict)
        is expected
    )


def testFindingSummary_whenUnnamedMatch_showsContextWithoutUrlSecrets() -> None:
    summary = agent_nuclei._finding_summary(
        {
            "template-id": "test-page",
            "type": "http",
            "matched-at": "https://user:pass@example.org/path?key=hidden",
            "response": "HTTP/1.1 200 OK\r\n",
        }
    )
    assert "`test-page`" in summary and "`example.org`" in summary
    assert "HTTP status**: 200" in summary and "No named matcher" in summary
    assert "pass" not in summary and "hidden" not in summary


def testFindingSummary_whenMalformedFields_omitsInvalidEvidence() -> None:
    summary = agent_nuclei._finding_summary(
        {
            "info": None,
            "matched-at": 42,
            "response": 200,
            "extracted-results": "invalid",
            "matcher-name": "",
            "matcher-status": True,
        }
    )
    assert "`Unnamed template`" in summary
    assert "**Host**" not in summary
    assert "**HTTP status**" not in summary
    assert "**Extracted values**" not in summary
    assert "**Matcher**" not in summary
    assert "No named matcher" in summary


def testFindingSummary_whenExtractedValues_retainsEvidence() -> None:
    summary = agent_nuclei._finding_summary(
        {"info": {"name": "Version"}, "extracted-results": ["tls12"]}
    )
    assert "Version" in summary and "tls12" in summary
    assert "None" not in summary


def testParseOutput_whenPrivateHeaders_redactsRenderedTechnicalDetail(
    tmp_path: pathlib.Path,
    nuclei_agent_no_url_scope: agent_nuclei.AgentNuclei,
    mocker: plugin.MockerFixture,
) -> None:
    result = json.loads(
        pathlib.Path("tests/result_nuclei.json").read_text().splitlines()[0]
    )
    result["response"] = (
        "HTTP/1.1 200 OK\r\nSet-Cookie: sid=synthetic-private\r\n\r\nresponse"
    )
    result["curl-command"] = "curl -b sid=synthetic-private https://example.org/"
    result["extracted-results"] = ["Set-Cookie: sid=synthetic-private"]
    output = tmp_path / "result.json"
    output.write_text(json.dumps(result))
    mocker.patch.object(agent_nuclei, "OUTPUT_PATH", str(output))
    report = mocker.patch.object(nuclei_agent_no_url_scope, "report_vulnerability")
    nuclei_agent_no_url_scope._parse_output()
    report.assert_called_once()
    detail = report.call_args.kwargs["technical_detail"]
    assert "synthetic-private" not in detail
    assert "Set-Cookie: [redacted]" in detail
    assert "HTTP status**: 200" in detail
    assert "Reproduction" not in detail


def testFindingSummary_whenManyValues_limitsSummarySize() -> None:
    summary = agent_nuclei._finding_summary({"extracted-results": ["x" * 800] * 12})
    assert "Unnamed template" in summary
    assert "2 additional values omitted" in summary
    assert "x" * 257 not in summary


def testParseOutput_whenOversizedEvidence_labelsEachTruncatedBlock(
    tmp_path: pathlib.Path,
    nuclei_agent_no_url_scope: agent_nuclei.AgentNuclei,
    mocker: plugin.MockerFixture,
) -> None:
    result = json.loads(
        pathlib.Path("tests/result_nuclei.json").read_text().splitlines()[0]
    )
    limit = agent_nuclei.FINDING_MAX_SIZE
    for name in ("curl-command", "request", "response"):
        result[name] = "x" * limit + "hidden-tail"
    output = tmp_path / "result.json"
    output.write_text(json.dumps(result))
    mocker.patch.object(agent_nuclei, "OUTPUT_PATH", str(output))
    report = mocker.patch.object(nuclei_agent_no_url_scope, "report_vulnerability")
    nuclei_agent_no_url_scope._parse_output()
    detail = report.call_args.kwargs["technical_detail"]
    assert detail.count(f"(first {limit} characters)") == 3
    assert detail.count("x" * limit) == 3
    assert "hidden-tail" not in detail


@pytest.mark.parametrize("count", [10, 1000])
def testParseOutput_whenExtractedValues_capsMetadataAndCountsOmissions(
    count: int,
    tmp_path: pathlib.Path,
    nuclei_agent_no_url_scope: agent_nuclei.AgentNuclei,
    mocker: plugin.MockerFixture,
) -> None:
    result = json.loads(
        pathlib.Path("tests/result_nuclei.json").read_text().splitlines()[0]
    )
    values = [f"value-{index}" for index in range(count)]
    result["extracted-results"] = values
    output = tmp_path / "result.json"
    output.write_text(json.dumps(result))
    mocker.patch.object(agent_nuclei, "OUTPUT_PATH", str(output))
    report = mocker.patch.object(nuclei_agent_no_url_scope, "report_vulnerability")
    nuclei_agent_no_url_scope._parse_output()
    detail = report.call_args.kwargs["technical_detail"]
    metadata = json.loads(
        detail.split("#### Report metadata\n\n```json\n")[1].split("\n```")[0]
    )
    assert metadata["extracted-results"] == values[:10]
    if count > 10:
        assert metadata["extracted-results-omitted"] == count - 10
        assert f"{count - 10} additional values omitted" in detail
    else:
        assert "extracted-results-omitted" not in metadata
        assert "additional values omitted" not in detail


@pytest.mark.parametrize(
    ("target", "expected_host"),
    [
        ("2001:db8::1", "[2001:db8::1]"),
        ("https://[::1]/a", "[::1]"),
        ("https://user:private@[2001:db8::2]:443/path?private", "[2001:db8::2]:443"),
        ("[::1]:8443", "[::1]:8443"),
        ("example.org:443", "example.org:443"),
    ],
)
def testFindingSummary_whenHostWithOptionalPort_preservesAddress(
    target: str, expected_host: str
) -> None:
    summary = agent_nuclei._finding_summary({"matched-at": target})
    assert f"- **Host**: `{expected_host}`" in summary.splitlines()
    assert "private" not in summary


@pytest.mark.parametrize("status", [{}, {"matcher-status": False}])
def testFindingSummary_whenMatcherUnconfirmed_explainsMissingEvidence(
    status: dict[str, bool],
) -> None:
    summary = agent_nuclei._finding_summary({"matcher-name": "example", **status})
    assert "**Matcher**" not in summary
    assert (
        "No named matcher was confirmed and no extracted value was supplied." in summary
    )


def testFindingSummary_whenMatcherConfirmed_displaysNameWithoutFallback() -> None:
    summary = agent_nuclei._finding_summary(
        {"matcher-name": "example", "matcher-status": True}
    )
    assert "- **Matcher**: `example`" in summary
    assert "No named matcher" not in summary


@mock.patch(
    "agent.agent_nuclei.OUTPUT_PATH",
    "./tests/result_nuclei_fingerprinthub_binary_fp.json",
)
def testAgentNuclei_whenFingerprintHubMatchesBinaryPayload_shouldNotReport(
    scan_message: message.Message,
    nuclei_agent_no_url_scope: agent_nuclei.AgentNuclei,
    mocker: plugin.MockerFixture,
) -> None:
    """The upstream `fingerprinthub-web-fingerprints` template runs case-insensitive word
    matchers over the response body. A random marker inside an application/octet-stream binary
    payload (here `zoho` inside encoded bytes) does not mean the host runs that technology, so
    the finding must not be reported."""
    mocker.patch("subprocess.run", return_value=None)
    mock_report_vulnerability = mocker.patch(
        "agent.agent_nuclei.AgentNuclei.report_vulnerability", return_value=None
    )

    nuclei_agent_no_url_scope.process(scan_message)

    mock_report_vulnerability.assert_not_called()


@mock.patch(
    "agent.agent_nuclei.OUTPUT_PATH",
    "./tests/result_nuclei_fingerprinthub_web.json",
)
def testAgentNuclei_whenFingerprintHubMatchesWebPage_shouldReport(
    scan_message: message.Message,
    nuclei_agent_no_url_scope: agent_nuclei.AgentNuclei,
    mocker: plugin.MockerFixture,
) -> None:
    """A FingerprintHub technology match on an HTML web response must still be reported: the
    suppression only covers non-textual binary payloads."""
    mocker.patch("subprocess.run", return_value=None)
    mock_report_vulnerability = mocker.patch(
        "agent.agent_nuclei.AgentNuclei.report_vulnerability", return_value=None
    )

    nuclei_agent_no_url_scope.process(scan_message)

    mock_report_vulnerability.assert_called_once()
    assert (
        "FingerprintHub Technology Fingerprint"
        in mock_report_vulnerability.call_args.kwargs["entry"].title
    )


@pytest.mark.parametrize(
    ("nuclei_data_dict", "expected"),
    [
        (
            {
                "template-id": "some-other-template",
                "response": "HTTP/1.1 200 OK\r\n"
                "Content-Type: application/octet-stream\r\n\r\nbody",
            },
            False,
        ),
        (
            {
                "template-id": agent_nuclei.FINGERPRINTHUB_WEB_FINGERPRINTS_TEMPLATE_ID,
                "response": None,
            },
            False,
        ),
        (
            {
                "template-id": agent_nuclei.FINGERPRINTHUB_WEB_FINGERPRINTS_TEMPLATE_ID,
                "response": "",
            },
            False,
        ),
        (
            {
                "template-id": agent_nuclei.FINGERPRINTHUB_WEB_FINGERPRINTS_TEMPLATE_ID,
                "response": 123,
            },
            False,
        ),
        (
            {
                "template-id": agent_nuclei.FINGERPRINTHUB_WEB_FINGERPRINTS_TEMPLATE_ID,
                "response": "HTTP/1.1 200 OK\r\nServer: nginx\r\n\r\nbody",
            },
            False,
        ),
        (
            {
                "template-id": agent_nuclei.FINGERPRINTHUB_WEB_FINGERPRINTS_TEMPLATE_ID,
                "response": "HTTP/1.1 200 OK\r\n"
                "Content-Type: text/html; charset=utf-8\r\n\r\nbody",
            },
            False,
        ),
        (
            {
                "template-id": agent_nuclei.FINGERPRINTHUB_WEB_FINGERPRINTS_TEMPLATE_ID,
                "response": "HTTP/1.1 200 OK\r\n"
                "Content-Type: application/json\r\n\r\nbody",
            },
            False,
        ),
        (
            {
                "template-id": agent_nuclei.FINGERPRINTHUB_WEB_FINGERPRINTS_TEMPLATE_ID,
                "response": "HTTP/1.1 200 OK\r\n"
                "Content-Type: application/javascript\r\n\r\nbody",
            },
            False,
        ),
        (
            {
                "template-id": agent_nuclei.FINGERPRINTHUB_WEB_FINGERPRINTS_TEMPLATE_ID,
                "response": "HTTP/1.1 200 OK\r\n"
                "Content-Type: application/xhtml+xml\r\n\r\nbody",
            },
            False,
        ),
        (
            {
                "template-id": agent_nuclei.FINGERPRINTHUB_WEB_FINGERPRINTS_TEMPLATE_ID,
                "response": "HTTP/1.1 200 OK\r\n"
                "Content-Type: image/svg+xml\r\n\r\n<svg></svg>",
            },
            False,
        ),
        (
            {
                "template-id": agent_nuclei.FINGERPRINTHUB_WEB_FINGERPRINTS_TEMPLATE_ID,
                "response": "HTTP/1.1 200 OK\r\n"
                "Content-Type: application/octet-stream\r\n\r\nbody",
            },
            True,
        ),
        (
            {
                "template-id": agent_nuclei.FINGERPRINTHUB_WEB_FINGERPRINTS_TEMPLATE_ID,
                "response": "HTTP/1.1 200 OK\r\n"
                "Content-Type: application/octet-stream; charset=binary\r\n\r\nbody",
            },
            True,
        ),
        (
            {
                "template-id": agent_nuclei.FINGERPRINTHUB_WEB_FINGERPRINTS_TEMPLATE_ID,
                "response": "HTTP/1.1 200 OK\r\n"
                "Content-Type: APPLICATION/OCTET-STREAM\r\n\r\nbody",
            },
            True,
        ),
        (
            {
                "template-id": agent_nuclei.FINGERPRINTHUB_WEB_FINGERPRINTS_TEMPLATE_ID,
                "response": "HTTP/1.1 200 OK\r\nContent-Type: image/png\r\n\r\nbody",
            },
            True,
        ),
        (
            {
                "template-id": agent_nuclei.FINGERPRINTHUB_WEB_FINGERPRINTS_TEMPLATE_ID,
                "response": "HTTP/1.1 200 OK\r\nContent-Type: application/pdf\r\n\r\nbody",
            },
            True,
        ),
        (
            {
                "template-id": agent_nuclei.FINGERPRINTHUB_WEB_FINGERPRINTS_TEMPLATE_ID,
                "response": "HTTP/1.1 200 OK\r\n"
                "Content-Type: application/vnd.api+json\r\n\r\nbody",
            },
            False,
        ),
        (
            {
                "template-id": agent_nuclei.FINGERPRINTHUB_WEB_FINGERPRINTS_TEMPLATE_ID,
                "response": "HTTP/1.1 200 OK\r\n"
                "Content-Type: application/problem+xml\r\n\r\nbody",
            },
            False,
        ),
        (
            {
                "template-id": agent_nuclei.FINGERPRINTHUB_WEB_FINGERPRINTS_TEMPLATE_ID,
                "response": "HTTP/1.1 200 OK\r\nContent-Type: text/css\r\n\r\nbody",
            },
            False,
        ),
        (
            {
                "template-id": agent_nuclei.FINGERPRINTHUB_WEB_FINGERPRINTS_TEMPLATE_ID,
                "response": "HTTP/1.1 200 OK\r\n"
                "Content-Type: application/graphql\r\n\r\nbody",
            },
            False,
        ),
        (
            {
                "template-id": agent_nuclei.FINGERPRINTHUB_WEB_FINGERPRINTS_TEMPLATE_ID,
                "response": "HTTP/1.1 200 OK\r\n"
                "Content-Type: binary/octet-stream\r\n\r\nbody",
            },
            True,
        ),
        (
            {
                "template-id": agent_nuclei.FINGERPRINTHUB_WEB_FINGERPRINTS_TEMPLATE_ID,
                "response": "HTTP/1.1 200 OK\r\n"
                "Content-Type: application/x-bzip\r\n\r\nbody",
            },
            True,
        ),
        (
            {
                "template-id": agent_nuclei.FINGERPRINTHUB_WEB_FINGERPRINTS_TEMPLATE_ID,
                "response": "HTTP/1.1 200 OK\r\nContent-Type: application/zstd\r\n\r\nbody",
            },
            True,
        ),
        (
            {
                "template-id": agent_nuclei.FINGERPRINTHUB_WEB_FINGERPRINTS_TEMPLATE_ID,
                "response": "HTTP/1.1 200 OK\r\n"
                "Content-Type: application/x-compress\r\n\r\nbody",
            },
            True,
        ),
        (
            {
                "template-id": agent_nuclei.FINGERPRINTHUB_WEB_FINGERPRINTS_TEMPLATE_ID,
                "response": "HTTP/1.1 200 OK\r\n"
                "Content-Type: application/protobuf\r\n\r\nbody",
            },
            True,
        ),
        (
            {
                "template-id": agent_nuclei.FINGERPRINTHUB_WEB_FINGERPRINTS_TEMPLATE_ID,
                "response": "HTTP/1.1 200 OK\r\n"
                "Content-Type: application/vnd.openxmlformats-officedocument."
                "wordprocessingml.document\r\n\r\nbody",
            },
            True,
        ),
        (
            {
                "template-id": agent_nuclei.FINGERPRINTHUB_WEB_FINGERPRINTS_TEMPLATE_ID,
                "response": "HTTP/1.1 200 OK\r\n"
                "Content-Type: application/vnd.ms-excel\r\n\r\nbody",
            },
            True,
        ),
        (
            {
                "template-id": agent_nuclei.FINGERPRINTHUB_WEB_FINGERPRINTS_TEMPLATE_ID,
                "response": "HTTP/1.1 200 OK\r\n"
                "Content-Type: application/font-woff\r\n\r\nbody",
            },
            True,
        ),
        (
            {
                "template-id": agent_nuclei.FINGERPRINTHUB_WEB_FINGERPRINTS_TEMPLATE_ID,
                "response": "HTTP/1.1 200 OK\r\n"
                "Content-Type: application/vnd.ms-fontobject\r\n\r\nbody",
            },
            True,
        ),
    ],
    ids=[
        "different-template-id",
        "missing-response",
        "empty-response",
        "non-string-response",
        "missing-content-type",
        "html-response",
        "json-response",
        "javascript-response",
        "xhtml-response",
        "svg-response",
        "octet-stream",
        "octet-stream-with-parameters",
        "uppercase-octet-stream",
        "image-png",
        "application-pdf",
        "json-suffix",
        "xml-suffix",
        "text-css",
        "unclassified-application-type",
        "binary-octet-stream",
        "application-x-bzip",
        "application-zstd",
        "application-x-compress",
        "application-protobuf",
        "office-openxml",
        "office-vnd-ms",
        "application-font-woff",
        "application-vnd-ms-fontobject",
    ],
)
def testIsFingerprintHubWebFingerprintsBinaryPayloadFp_whenConservativeBranches_returnsExpected(
    nuclei_data_dict: dict[str, Any], expected: bool
) -> None:
    """The predicate suppresses only a fingerprinthub-web-fingerprints event whose response
    declares a non-textual binary Content-Type; another template, a missing/empty/non-string
    response, a missing Content-Type or a textual web response must stay reportable."""
    assert (
        agent_nuclei._is_fingerprinthub_web_fingerprints_binary_payload_fp(
            nuclei_data_dict
        )
        is expected
    )


@mock.patch(
    "agent.agent_nuclei.OUTPUT_PATH",
    "./tests/result_nuclei_https_to_http_redirect_cross_host_fp.json",
)
def testAgentNuclei_whenHttpsToHttpRedirectIsCrossSite_shouldNotReport(
    scan_message: message.Message,
    nuclei_agent_no_url_scope: agent_nuclei.AgentNuclei,
    mocker: plugin.MockerFixture,
) -> None:
    """The upstream `https-to-http-redirect` template flags any https:// response whose
    `Location` header points at an http:// URL without comparing hosts. A cross-site redirect
    to a different service (here a bare IP answering with a canonical `http://www.example.com/`)
    is not a downgrade of the scanned host's own service, so the finding must not be reported."""
    mocker.patch("subprocess.run", return_value=None)
    mock_report_vulnerability = mocker.patch(
        "agent.agent_nuclei.AgentNuclei.report_vulnerability", return_value=None
    )

    nuclei_agent_no_url_scope.process(scan_message)

    mock_report_vulnerability.assert_not_called()


@mock.patch(
    "agent.agent_nuclei.OUTPUT_PATH",
    "./tests/result_nuclei_https_to_http_redirect_same_site.json",
)
def testAgentNuclei_whenHttpsToHttpRedirectIsSameSite_shouldReport(
    scan_message: message.Message,
    nuclei_agent_no_url_scope: agent_nuclei.AgentNuclei,
    mocker: plugin.MockerFixture,
) -> None:
    """An https:// to http:// redirect within the same registrable domain (`example.com` to
    `www.example.com`) is a genuine downgrade of the scanned organisation's site and must still
    be reported: the suppression only covers a different-site redirect destination."""
    mocker.patch("subprocess.run", return_value=None)
    mock_report_vulnerability = mocker.patch(
        "agent.agent_nuclei.AgentNuclei.report_vulnerability", return_value=None
    )

    nuclei_agent_no_url_scope.process(scan_message)

    mock_report_vulnerability.assert_called_once()
    assert (
        "HTTPS to HTTP redirect Misconfiguration"
        in mock_report_vulnerability.call_args.kwargs["entry"].title
    )


@pytest.mark.parametrize(
    ("nuclei_data_dict", "expected"),
    [
        (
            {
                "template-id": "some-other-template",
                "matched-at": "https://203.0.113.10:443",
                "response": "HTTP/1.1 301 Moved Permanently\r\n"
                "Location: http://www.example.com/\r\n\r\n",
            },
            False,
        ),
        (
            {
                "template-id": agent_nuclei.HTTPS_TO_HTTP_REDIRECT_TEMPLATE_ID,
                "matched-at": "https://203.0.113.10:443",
                "response": None,
            },
            False,
        ),
        (
            {
                "template-id": agent_nuclei.HTTPS_TO_HTTP_REDIRECT_TEMPLATE_ID,
                "matched-at": "https://203.0.113.10:443",
                "response": "",
            },
            False,
        ),
        (
            {
                "template-id": agent_nuclei.HTTPS_TO_HTTP_REDIRECT_TEMPLATE_ID,
                "matched-at": "https://203.0.113.10:443",
                "response": 123,
            },
            False,
        ),
        (
            {
                "template-id": agent_nuclei.HTTPS_TO_HTTP_REDIRECT_TEMPLATE_ID,
                "response": "HTTP/1.1 301 Moved Permanently\r\n"
                "Location: http://www.example.com/\r\n\r\n",
            },
            False,
        ),
        (
            {
                "template-id": agent_nuclei.HTTPS_TO_HTTP_REDIRECT_TEMPLATE_ID,
                "matched-at": "",
                "response": "HTTP/1.1 301 Moved Permanently\r\n"
                "Location: http://www.example.com/\r\n\r\n",
            },
            False,
        ),
        (
            {
                "template-id": agent_nuclei.HTTPS_TO_HTTP_REDIRECT_TEMPLATE_ID,
                "matched-at": 123,
                "response": "HTTP/1.1 301 Moved Permanently\r\n"
                "Location: http://www.example.com/\r\n\r\n",
            },
            False,
        ),
        (
            {
                "template-id": agent_nuclei.HTTPS_TO_HTTP_REDIRECT_TEMPLATE_ID,
                "matched-at": "https:///path",
                "response": "HTTP/1.1 301 Moved Permanently\r\n"
                "Location: http://www.example.com/\r\n\r\n",
            },
            False,
        ),
        (
            {
                "template-id": agent_nuclei.HTTPS_TO_HTTP_REDIRECT_TEMPLATE_ID,
                "matched-at": "https://app.example.com",
                "response": "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n"
                "<html></html>",
            },
            False,
        ),
        (
            {
                "template-id": agent_nuclei.HTTPS_TO_HTTP_REDIRECT_TEMPLATE_ID,
                "matched-at": "https://app.example.com",
                "response": "HTTP/1.1 301 Moved Permanently\r\n"
                "Location: https://www.example.com/\r\n\r\n",
            },
            False,
        ),
        (
            {
                "template-id": agent_nuclei.HTTPS_TO_HTTP_REDIRECT_TEMPLATE_ID,
                "matched-at": "https://203.0.113.10:443",
                "response": "HTTP/1.1 301 Moved Permanently\r\n"
                "Location: http://www.example.com/\r\n\r\n",
            },
            True,
        ),
        (
            {
                "template-id": agent_nuclei.HTTPS_TO_HTTP_REDIRECT_TEMPLATE_ID,
                "matched-at": "https://example.com",
                "response": "HTTP/1.1 301 Moved Permanently\r\n"
                "Location: http://www.example.com/\r\n\r\n",
            },
            False,
        ),
        (
            {
                "template-id": agent_nuclei.HTTPS_TO_HTTP_REDIRECT_TEMPLATE_ID,
                "matched-at": "https://app.example.com",
                "response": "HTTP/1.1 301 Moved Permanently\r\n"
                "Location: http://www.other.com/\r\n\r\n",
            },
            True,
        ),
        (
            {
                "template-id": agent_nuclei.HTTPS_TO_HTTP_REDIRECT_TEMPLATE_ID,
                "matched-at": "https://app.example.com",
                "response": "HTTP/1.1 301 Moved Permanently\r\n"
                "Location: http://app.example.com/\r\n\r\n",
            },
            False,
        ),
        (
            {
                "template-id": agent_nuclei.HTTPS_TO_HTTP_REDIRECT_TEMPLATE_ID,
                "matched-at": "https://App.Example.com/",
                "response": "HTTP/1.1 301 Moved Permanently\r\n"
                "Location: http://app.example.com./\r\n\r\n",
            },
            False,
        ),
        (
            {
                "template-id": agent_nuclei.HTTPS_TO_HTTP_REDIRECT_TEMPLATE_ID,
                "matched-at": "https://app.example.com:8443/",
                "response": "HTTP/1.1 301 Moved Permanently\r\n"
                "Location: http://app.example.com:8080/\r\n\r\n",
            },
            False,
        ),
        (
            {
                "template-id": agent_nuclei.HTTPS_TO_HTTP_REDIRECT_TEMPLATE_ID,
                "matched-at": "https://[2001:db8::1]:443",
                "response": "HTTP/1.1 301 Moved Permanently\r\n"
                "Location: http://[2001:db8::2]/\r\n\r\n",
            },
            True,
        ),
        (
            {
                "template-id": agent_nuclei.HTTPS_TO_HTTP_REDIRECT_TEMPLATE_ID,
                "matched-at": "https://[2001:db8::1]:443",
                "response": "HTTP/1.1 301 Moved Permanently\r\n"
                "Location: http://[2001:db8::1]/\r\n\r\n",
            },
            False,
        ),
        (
            {
                "template-id": agent_nuclei.HTTPS_TO_HTTP_REDIRECT_TEMPLATE_ID,
                "matched-at": "https://[2001:db8::1]:443",
                "response": "HTTP/1.1 301 Moved Permanently\r\n"
                "Location: http://[2001:0db8:0:0:0:0:0:1]/\r\n\r\n",
            },
            False,
        ),
        (
            {
                "template-id": agent_nuclei.HTTPS_TO_HTTP_REDIRECT_TEMPLATE_ID,
                "matched-at": "https://app.example.com",
                "response": "HTTP/1.1 301 Moved Permanently\r\n"
                "Location: http:///path\r\n\r\n",
            },
            False,
        ),
        (
            {
                "template-id": agent_nuclei.HTTPS_TO_HTTP_REDIRECT_TEMPLATE_ID,
                "matched-at": "https://./path",
                "response": "HTTP/1.1 301 Moved Permanently\r\n"
                "Location: http://www.example.com/\r\n\r\n",
            },
            False,
        ),
        (
            {
                "template-id": agent_nuclei.HTTPS_TO_HTTP_REDIRECT_TEMPLATE_ID,
                "matched-at": "https://app.example.com",
                "response": "HTTP/1.1 301 Moved Permanently\r\n"
                "Location: http://./\r\n\r\n",
            },
            False,
        ),
        (
            {
                "template-id": agent_nuclei.HTTPS_TO_HTTP_REDIRECT_TEMPLATE_ID,
                "matched-at": "https://app.example.com",
                "response": "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n"
                '<html><head><META HTTP-EQUIV="REFRESH" '
                'CONTENT="0; url=http://www.other.com/"></head></html>',
            },
            True,
        ),
        (
            {
                "template-id": agent_nuclei.HTTPS_TO_HTTP_REDIRECT_TEMPLATE_ID,
                "matched-at": "https://app.example.com",
                "response": "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n"
                '<html><head><meta http-equiv="refresh" '
                'content="0; url=http://www.example.com/"></head></html>',
            },
            False,
        ),
        (
            {
                "template-id": agent_nuclei.HTTPS_TO_HTTP_REDIRECT_TEMPLATE_ID,
                "matched-at": "https://app.example.com",
                "response": "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n"
                '<html><head><meta http-equiv="refresh" '
                'content="0; url=http://app.example.com/"></head></html>',
            },
            False,
        ),
        (
            {
                "template-id": agent_nuclei.HTTPS_TO_HTTP_REDIRECT_TEMPLATE_ID,
                "matched-at": "https://app.example.com",
                "response": "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n"
                '<html><head><meta http-equiv="refresh" '
                'content="0; url=https://www.example.com/"></head></html>',
            },
            False,
        ),
    ],
    ids=[
        "different-template-id",
        "missing-response",
        "empty-response",
        "non-string-response",
        "missing-matched-at",
        "empty-matched-at",
        "non-string-matched-at",
        "malformed-matched-at",
        "no-redirect-destination",
        "https-location",
        "cross-site-ip-to-domain-location",
        "same-registrable-domain-location",
        "cross-domain-location",
        "same-host-location",
        "same-host-case-trailing-dot",
        "same-host-different-port",
        "cross-site-ipv6",
        "same-host-ipv6",
        "same-host-noncanonical-ipv6",
        "malformed-location",
        "dots-only-matched-at",
        "dots-only-location",
        "cross-domain-meta-refresh",
        "same-registrable-domain-meta-refresh",
        "same-host-meta-refresh",
        "https-meta-refresh",
    ],
)
def testIsHttpsToHttpRedirectCrossSiteFp_whenConservativeBranches_returnsExpected(
    nuclei_data_dict: dict[str, Any], expected: bool
) -> None:
    """The predicate suppresses only an https-to-http-redirect event whose http:// redirect
    destination belongs to a different site (a different registrable domain, or a different host
    when either side is an IP address); a different template, missing/unparseable response or
    target, same-site/same-host redirect or non-http location must stay reportable."""
    assert (
        agent_nuclei._is_https_to_http_redirect_cross_site_fp(nuclei_data_dict)
        is expected
    )
