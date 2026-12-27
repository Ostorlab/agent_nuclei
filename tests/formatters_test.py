"""Unit test for the findings formatters."""

from pytest_mock import plugin

from agent import formatters


def testTruncate_always_shouldTruncateString() -> None:
    """Ensure the truncate formatter returns the correct number of characters & adds `...` at the end."""
    long_string = "Sed ut perspiciatis unde omnis iste natus error sit voluptatem accusantium doloremque laudantium"

    truncated = formatters.truncate(long_string, truncate_size=20)

    assert truncated == "Sed ut perspiciatis ..."


def testMinifyDict_whenSimpleDict_shouldMinifyStringValues(
    mocker: plugin.MockerFixture,
) -> None:
    """Ensure the minify dict method return correct values for a simple dictionary."""
    # Mock the default value of the truncate method, and set it to a small number.
    mocker.patch.object(formatters.minify_dict, "__defaults__", (5,))

    input_dict = {
        "key1": "very long string value.....",
        "key2": "another very long string value.....",
        "key3": "a third very long string value.....",
    }
    minified_dict = formatters.minify_dict(input_dict, formatters.truncate)

    assert minified_dict == {
        "key1": "very ...",
        "key2": "anoth...",
        "key3": "a thi...",
    }


def testMinifyDict_whenNestedDict_shouldMinifyStringValues(
    mocker: plugin.MockerFixture,
) -> None:
    """Ensure the minify dict method return correct values for nested dictionaries."""
    mocker.patch.object(formatters.minify_dict, "__defaults__", (2,))
    input_dict = {
        "key1": "very long string value.....",
        "key2": {"key3": {"key4": "key4 very long string value...."}, "key5": 5},
        "key6": "a third very long string value.....",
    }

    minified_dict = formatters.minify_dict(input_dict, formatters.truncate)

    assert minified_dict == {
        "key1": "ve...",
        "key2": {"key3": {"key4": "ke..."}, "key5": 5},
        "key6": "a ...",
    }


def testMinifyDict_whenNestedDictsAndList_shouldMinifyStringValues(
    mocker: plugin.MockerFixture,
) -> None:
    """Ensure the minify dict method return correct values for nested dictionaries and lists."""
    mocker.patch.object(formatters.minify_dict, "__defaults__", (3,))
    input_dict = {
        "key1": "very long string value.....",
        "key2": {
            "key3": {
                "listValues": [
                    {"key4": "key4 very long string value...."},
                    {"key6": 42},
                ]
            },
            "key5": 42,
        },
    }
    minified_dict = formatters.minify_dict(input_dict, formatters.truncate)

    assert minified_dict == {
        "key1": "ver...",
        "key2": {
            "key3": {
                "listValues": [
                    {"key4": "key..."},
                    {"key6": 42},
                ]
            },
            "key5": 42,
        },
    }


def testReportEvidence_whenPrivateHeaders_redactsCopyAndPreservesOriginal() -> None:
    raw = {
        "request": "GET / HTTP/1.1\r\nCookie: sid=hidden\r\nAuthorization: Bearer hidden\r\n\r\n",
        "response": "HTTP/1.1 200 OK\r\nSet-Cookie: sid=hidden\r\n folded-hidden\r\nsEt-CoOkIe: second=hidden\r\nContent-Type: text/plain\r\n\r\nbody",
        "curl-command": "curl -H 'Cookie: sid=hidden' https://example.org/",
        "extracted-results": ["Set-Cookie: sid=hidden", "visible"],
        "metadata": {"Cookie": "hidden"},
    }
    safe = formatters.report_evidence(raw)
    assert "hidden" not in str(safe)
    assert safe["response"].lower().count("set-cookie: [redacted]") == 2
    assert "Content-Type: text/plain\r\n\r\nbody" in safe["response"]
    assert "curl-command" not in safe
    assert safe["extracted-results"][1] == "visible"
    assert "sid=hidden" in raw["response"]
    assert raw["metadata"] == {"Cookie": "hidden"}


def testReportEvidence_whenOrdinaryHeaders_preservesEvidence() -> None:
    raw = {
        "response": "HTTP/1.1 200 OK\nServer: example\n\nbody",
        "curl-command": "curl https://example.org/",
    }
    assert formatters.report_evidence(raw) == raw


def testReportBlock_whenCodeFencesInEvidence_keepsBlockIntact() -> None:
    for language in (None, "bad\nheading"):
        block = formatters.report_block("Response", language, "start\n```\nend")
        assert block == "#### Response\n\n````text\nstart\n```\nend\n````\n\n"


def testReportEvidence_whenApiHeadersPresent_masksValuesAndDropsCommand() -> None:
    raw = {
        "request": "X-Api-Key: private\r\nx-auth-token: private",
        "headers": {"X-Auth-Token": "private"},
        "curl-command": "curl -H 'X-Api-Key: private' https://host.example",
    }
    safe = formatters.report_evidence(raw)
    assert "private" not in str(safe)
    assert "curl-command" not in safe


def testReportEvidence_whenShortProxyUserOption_omitsCommand() -> None:
    assert "curl-command" not in formatters.report_evidence(
        {"curl-command": "curl -U user:private https://host.example"}
    )


def testReportEvidence_whenCommandIsNotText_omitsCommand() -> None:
    assert "curl-command" not in formatters.report_evidence(
        {"curl-command": ["invalid"]}
    )
