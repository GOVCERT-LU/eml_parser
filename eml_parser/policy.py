"""The policy which parses the header fields of a message, and the limits up to which they are parsed in structured form."""

import collections
import collections.abc
import contextlib
import contextvars
import email.errors
import email.headerregistry
import email.message
import email.policy
import logging
import typing

import regex

import eml_parser.compat
import eml_parser.constants
import eml_parser.decode
import eml_parser.regexes

logger = logging.getLogger(__name__)

# Header fields which contain e-mail addresses, they are parsed by the stdlib address parser.
_ADDRESS_HEADERS = frozenset(('sender', 'resent-sender', 'to', 'resent-to', 'cc', 'resent-cc', 'bcc', 'resent-bcc', 'from', 'resent-from', 'reply-to'))

# Header fields with MIME parameters, and the length up to which the stdlib parses them in reasonable time (about 20 ms),
# see `CustomPolicy.unparsed_header_value()`.
_MIME_PARAMETER_HEADERS = frozenset(('content-type', 'content-disposition'))
_MAX_PARAMETER_TEXT = 32 * 1024

# The digits of a section number beyond the 640 which `int()` accepts whatever its limit is set to (4 300 by default).
_OVERLONG_SECTION_NUMBER_REGEX = regex.compile(r'\*[0-9]{640}\K[0-9]++')


class HeaderParsingLimitDefect(email.errors.HeaderDefect):
    """The message has more header fields or header bytes than are parsed in structured form, see `limit_header_parsing()`."""


# Defects of the stdlib address parser for values it renders without some of their addresses, or with made-up ones: an unterminated
# quote takes the rest of the value (`"John <a@b.example>` is a local part, `Cc: "` gives `<>`), and the text after an address is an
# invalid mailbox (`a@b.example x <c@d.example>` gives `a@b.example, <>`, in a group `a@b.example`). Older Python versions raise on some of these values instead.
_LOSSY_ADDRESS_DEFECTS = frozenset(('end of header inside quoted string', 'invalid address in address-list', 'invalid mailbox in mailbox-list'))


class LossyAddressParseError(IndexError):
    """The stdlib address parser loses addresses of a value, see `_LOSSY_ADDRESS_DEFECTS`.

    It is an IndexError, the error older Python versions raise for some of these values (bug 27257), so the same workarounds
    apply to all of them: the addresses are extracted by regex and the value is read with the compat32 policy.
    """


# The parsed header values of the message being parsed, by (policy, name, raw value), see `parsed_header_cache()`. None outside of it.
_PARSED_HEADERS: contextvars.ContextVar[dict[tuple[email.policy.Policy, str, str], tuple[str, str | None]] | None] = contextvars.ContextVar(
    'eml_parser_parsed_headers', default=None
)


@contextlib.contextmanager
def parsed_header_cache() -> collections.abc.Generator[None]:
    """Parse each header value at most once while the block runs, i.e. during one parse of a message (`EmlParser.decode_email_bytes()`).

    The stdlib parses a header value again on every access (`get()`, `get_all()`, `items()`), and one parse of a message accesses most
    fields several times. Inside the block `CustomPolicy.fetch_fixed_header()` keeps the parsed values in a dict which is dropped when the
    block ends, also on an exception, so no state is kept between messages. Its size is bounded by the message: only values within
    `constants.MAX_PARSED_HEADER_SIZE` and the header parsing limits of `limit_header_parsing()` are parsed. The cache belongs to the
    current context (thread or task), and a nested block, e.g. a message parsed from a `part_hook`, has its own. A thread started inside
    the block starts with an empty context: its header accesses are not cached, they give the same results.
    """
    token = _PARSED_HEADERS.set({})
    try:
        yield
    finally:
        _PARSED_HEADERS.reset(token)


class UnparsedHeaderValue(str):
    """A raw header value which is kept as it is instead of being run through the structured header parsers of the stdlib."""

    __slots__ = ()


class CustomPolicy(email.policy.EmailPolicy):
    """Custom parsing policy based on the default policy but relaxing some checks and early fixing invalid values.

    Attributes:
        email_regex: Pattern used to extract e-mail addresses from malformed headers.
    """

    email_regex: regex.Pattern[str] = eml_parser.regexes.email_no_force_tld_regex

    def __init__(self, email_regex: regex.Pattern[str] = eml_parser.regexes.email_no_force_tld_regex) -> None:
        """Constructor.

        Args:
            email_regex: Pattern used to extract e-mail addresses from malformed headers.
        """
        # Policies are immutable; the stdlib accepts any declared class attribute as keyword. The typeshed stubs do not know ours.
        custom: dict[str, typing.Any] = {'email_regex': email_regex}
        super().__init__(max_line_length=0, refold_source='none', **custom)

    @eml_parser.compat.override
    def header_source_parse(self, sourcelines: list[str]) -> tuple[str, str]:
        """Store a header field, with the section numbers of its MIME parameters (`name*0`, RFC 2231) cut to a length `int()` accepts.

        The stdlib converts them on every access to a parameter, also while it parses the message.

        Args:
            sourcelines: The lines of the header field.

        Returns:
            tuple: The name and the value to store.
        """
        name, value = super().header_source_parse(sourcelines)
        if name.lower() in _MIME_PARAMETER_HEADERS:
            value = _OVERLONG_SECTION_NUMBER_REGEX.sub('', value)

        return name, value

    @eml_parser.compat.override
    def header_fetch_parse(self, name: str, value: str) -> str:
        """Pass the name/value to the parent header_fetch_parse method for proper parsing, unless the value is too long to be parsed in reasonable time.

        Values beyond the header parsing limits of the message (`UnparsedHeaderValue`, see `limit_header_parsing()`) are not parsed either.

        Args:
            name: The name of the header field.
            value: The raw value.

        Returns:
            str: The parsed value, or the result of `unparsed_header_value()` if it is not parsed.
        """
        if isinstance(value, UnparsedHeaderValue):
            return self.unparsed_header_value(name, value)

        if len(value) <= eml_parser.constants.MAX_PARSED_HEADER_SIZE:
            return self.fetch_fixed_header(name, value)

        # The recursive descent parsers of the stdlib are quadratic in the length of a value, a megabyte of words takes seconds.
        logger.warning('Header field "%s" is %d characters long, it is not parsed.', name.lower(), len(value))
        return self.unparsed_header_value(name, value)

    @staticmethod
    def unparsed_header_value(name: str, value: str) -> str:
        """The raw value of a header field which is not run through the structured header parsers.

        The parameters of Content-Type and Content-Disposition are still parsed by the stdlib on every access (`get_param()`,
        `get_boundary()`, ...), quadratic in their number: 4 MB take minutes. Such values are cut after `_MAX_PARAMETER_TEXT`.

        Args:
            name: The name of the header field.
            value: The raw value.

        Returns:
            str: The value; the default date for a *Date* field.
        """
        header = name.lower()
        if header == 'date':
            return eml_parser.decode.default_date

        raw = str(email.policy.compat32.header_fetch_parse(name, value))
        if header not in _MIME_PARAMETER_HEADERS or len(raw) <= _MAX_PARAMETER_TEXT:
            return raw

        logger.warning('Header field "%s" is %d characters long, only its first %d characters are used.', header, len(raw), _MAX_PARAMETER_TEXT)
        cut = raw.rfind(';', 0, _MAX_PARAMETER_TEXT)
        return raw[: cut if cut > 0 else _MAX_PARAMETER_TEXT]

    def fetch_fixed_header(self, name: str, value: str) -> str:
        """Early fix parsing issues and pass the name/value to the parent header_fetch_parse method for proper parsing.

        Within `parsed_header_cache()` each value is parsed once and the result is reused on every further access. Exceptions are not
        cached, the value is parsed again on the next access. The warning is logged here, once per access, because `_fetch_fixed_header`
        must stay pure for the cache and would otherwise only warn on the first access.

        Args:
            name: The name of the header field.
            value: The raw value.

        Returns:
            str: The parsed value.
        """
        cache = _PARSED_HEADERS.get()
        if cache is None:
            result, warning = self._fetch_fixed_header(name, value)
        else:
            key = (self, name, value)
            cached = cache.get(key)
            if cached is None:
                cached = cache[key] = self._fetch_fixed_header(name, value)
            result, warning = cached

        if warning is not None:
            logger.warning(warning)

        return result

    def _fetch_fixed_header(self, name: str, value: str) -> tuple[str, str | None]:
        """Pure variant of `fetch_fixed_header` which reports its warning as the second return value instead of logging it.

        Args:
            name: The name of the header field.
            value: The raw value.

        Returns:
            tuple: The parsed value, and the warning or None.
        """
        header = name.lower()

        if header == 'message-id' and '[' in value and self.email_regex.match(value) is None:
            # try workaround for bad message-id formats
            m = self.email_regex.search(value)
            if m is None:
                return '', 'Header field "message-id" is in an invalid format and cannot be fixed, it will be dropped.'

            value = f'<{m.group(1)}>'
        elif header == 'date':
            return self._fetch_date(value)
        elif header in _ADDRESS_HEADERS:
            try:
                parsed = super().header_fetch_parse(name, value)
            except RecursionError:
                # This can happen when the recursion gets too deep in the stdlib recursive descent parser.
                # In this case, the header is certainly pathological. We still try to extract some addresses.
                return ', '.join(typing.cast('list[str]', self.email_regex.findall(value))), None

            if isinstance(parsed, email.headerregistry.BaseHeader) and any(str(defect) in _LOSSY_ADDRESS_DEFECTS for defect in parsed.defects):
                raise LossyAddressParseError(f'Header field "{header}" cannot be parsed without losing addresses.')

            return typing.cast('str', parsed), None

        try:
            return typing.cast('str', super().header_fetch_parse(name, value)), None
        except eml_parser.constants.STDLIB_HEADER_ERRORS:
            # The stdlib parsers fail on some malformed values, e.g. on a parameter `name*` without a value (IndexError) or with a
            # NUL in its RFC 2231 charset (ValueError) in Content-Type or Content-Disposition. This happens while the stdlib
            # parses the message, so the raw value is used instead.
            return self.unparsed_header_value(name, value), f'Header field "{header}" cannot be parsed, its raw value is used.'

    def _fetch_date(self, value: str) -> tuple[str, str | None]:
        """The date of a *Date* field in ISO format, see `_fetch_fixed_header()`.

        The raw value is parsed: the stdlib header class rewrites it (a year `0001` becomes 2001, a zone `+0099` becomes `+0139`).

        Args:
            value: The raw value.

        Returns:
            tuple: The date, and None as there is no warning.
        """
        return eml_parser.decode.robust_string2date(value).isoformat(), None


def limit_header_parsing(msg: email.message.Message) -> None:
    """Keep the header fields beyond the parsing limits of a message with their raw value, without structured parsing.

    Defence in depth against messages made of huge numbers of header fields: the header fields of the message and of all its MIME parts are
    counted in order, and once `constants.MAX_PARSED_HEADER_FIELDS` fields or `constants.MAX_PARSED_HEADER_BYTES` bytes of values are reached,
    the remaining values are marked as `UnparsedHeaderValue`. They stay in the output as raw text, so no evidence is lost, but they cost no
    more than copying them. The first occurrence of each field in `constants.ALWAYS_PARSED_HEADERS` is parsed in every part regardless, so that
    junk fields in front of them cannot hide the sender, the subject or the MIME structure. A `HeaderParsingLimitDefect` is added to the
    defects of the message, as exceeding the limits is a strong sign of a crafted message.

    Args:
        msg: The parsed message, modified in place.
    """
    fields = 0
    size = 0
    unparsed = 0
    parts = collections.deque([msg])

    # Iterative breadth first walk (the message's own fields first), Message.walk() recurses and fails on deeply nested parts.
    while parts:
        part = parts.popleft()

        if part.is_multipart():
            parts.extend(typing.cast('list[email.message.Message]', part.get_payload()))

        # The one use of a private attribute of the stdlib: Message has no public interface to replace a value in place. Deleting and
        # adding the fields again would reorder them, and each deletion scans all fields, which is quadratic in their number.
        headers = typing.cast('list[tuple[str, str]]', part._headers)  # type: ignore[attr-defined]  # ty: ignore[missing-attribute]  # noqa: SLF001
        always_parsed = set(eml_parser.constants.ALWAYS_PARSED_HEADERS)

        for i, (name, value) in enumerate(headers):
            fields += 1
            if len(value) <= eml_parser.constants.MAX_PARSED_HEADER_SIZE:
                size += len(value)

            lower_name = name.lower()
            if lower_name in always_parsed:
                always_parsed.discard(lower_name)
            elif fields > eml_parser.constants.MAX_PARSED_HEADER_FIELDS or size > eml_parser.constants.MAX_PARSED_HEADER_BYTES:
                headers[i] = (name, UnparsedHeaderValue(value))
                unparsed += 1

    if unparsed:
        description = (
            f'{fields} header fields with {size} bytes of values exceed the parsing limits of '
            f'{eml_parser.constants.MAX_PARSED_HEADER_FIELDS} fields and {eml_parser.constants.MAX_PARSED_HEADER_BYTES} bytes, '
            f'{unparsed} values are kept unparsed'
        )
        logger.warning('%s.', description)
        msg.defects.append(HeaderParsingLimitDefect(description))
