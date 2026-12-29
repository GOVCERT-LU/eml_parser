"""Reading the header fields of a message, working around the values the stdlib parsers fail on."""

import collections.abc
import contextlib
import email.errors
import email.header
import email.headerregistry
import email.message
import email.policy
import email.utils
import logging

import regex

import eml_parser.compat
import eml_parser.constants
import eml_parser.decode
import eml_parser.regexes

logger = logging.getLogger(__name__)

# Bounds for the stdlib address parser, see `_is_cheap_for_address_parser()`: a group of 32 KiB takes at most about 0.2 s,
# 500 nested groups or comments stay below the default recursion limit of 1 000.
_MAX_ADDRESS_PARSER_GROUP_TEXT = 32 * 1024
_MAX_ADDRESS_PARSER_NESTING = 500

# Text which looks like an address in a header field, in any script: a quoted or plain local part, "@" and a domain.
_ADDRESS_CANDIDATE_REGEX = regex.compile(r"""(?:"[^"@]*+"|(?<![^\s"<>(),:;\\@])[^\s"<>(),:;\\@]++)@[^\s"<>(),:;\\@]++""")
# The tokens of a mailbox: a quoted string (an unterminated quote is ignored), an escaped character, the text after "<", a special
# and other text.
_MAILBOX_TOKEN_REGEX = regex.compile(r"""(?<!\\)"(?:[^"\\]++|\\.)*+"|\\.|<[^<>]*+|[(),:;]|[^"\\<>(),:;]++""", regex.DOTALL)


class _RawPolicy(email.policy.Compat32):
    """Returns the header values as they are stored, see `raw_items()`."""

    @eml_parser.compat.override
    def header_fetch_parse(self, name: str, value: str) -> str:  # noqa: ARG002 - the interface of the stdlib
        """Return the stored value unchanged.

        Args:
            name: The name of the header field.
            value: Its stored value.

        Returns:
            str: *value*.
        """
        return value


_RAW_POLICY = _RawPolicy()


@contextlib.contextmanager
def using_policy(msg: email.message.Message, policy: email.policy.Policy) -> collections.abc.Generator[email.message.Message]:
    """Temporarily read the header fields of a message with another policy, restored on exit, also if an exception is raised.

    Args:
        msg: An e-mail message object or MIME part.
        policy: The policy to read it with.

    Yields:
        email.message.Message: *msg* with the other policy.
    """
    former_policy = msg.policy
    msg.policy = policy

    try:
        yield msg
    finally:
        msg.policy = former_policy


def raw_items(msg: email.message.Message) -> list[tuple[str, str]]:
    """Return the header fields of a message or MIME part as they are stored, without parsing their values.

    Args:
        msg: An e-mail message object or MIME part.

    Returns:
        list: The (name, value) pairs of all header fields, in order.
    """
    with using_policy(msg, _RAW_POLICY):
        return msg.items()


def header_items(msg: email.message.Message) -> collections.abc.Sequence[tuple[str, str | email.header.Header]]:
    """Return the header fields of a message or MIME part, falling back to the compat32 policy if parsing a value fails.

    The stdlib address parser fails with an IndexError on some malformed values (e.g. `Cc: "`) and with an
    AttributeError or TypeError on 8-bit values (bug 27257). Values parsed with compat32 may be `email.header.Header` objects.

    Args:
        msg: An e-mail message object or MIME part.

    Returns:
        list: The (name, value) pairs of all header fields, in order.
    """
    try:
        return msg.items()
    except eml_parser.constants.STDLIB_HEADER_ERRORS:
        logger.warning('Error parsing the header fields of a MIME part, falling back to the compat32 policy.')

    with using_policy(msg, email.policy.compat32):
        return msg.items()


def _raw_texts(msg: email.message.Message, name: str) -> list[str]:
    """The non-empty raw values of a header field as text: 8-bit bytes are UTF-8 (RFC 6532) or U+FFFD, encoded words are not decoded.

    Args:
        msg: An e-mail message object or MIME part.
        name: The name of the header field.

    Returns:
        list: The values, in order.
    """
    return [
        eml_parser.decode.encode_stored_text(value).decode('utf-8', 'replace')
        for field_name, value in raw_items(msg)
        if value and field_name.lower() == name.lower()
    ]


def _find_addresses(text: str, email_regex: regex.Pattern[str]) -> list[str]:
    """Find the e-mail addresses in the text of a header field, in order of appearance.

    An address *email_regex* does not know (a non-ASCII or quoted one) or of which it matches a fragment only (up to a character which
    could not be decoded) is returned as it is written, like the stdlib address parser does.

    Args:
        text: The text to search.
        email_regex: Pattern used to extract e-mail addresses.

    Returns:
        list: The addresses, as they are written.
    """
    found: list[str] = []
    for candidate in _ADDRESS_CANDIDATE_REGEX.findall(text):
        found.extend(('\ufffd' not in candidate and email_regex.findall(candidate)) or [candidate])

    return found


def regex_addresses(msg: email.message.Message, name: str, email_regex: regex.Pattern[str]) -> list[str]:
    """Extract the e-mail addresses of a header field by regex, for values the stdlib address parser fails on (bug 27257).

    Args:
        msg: An e-mail message object.
        name: The name of the header field.
        email_regex: Pattern used to extract e-mail addresses.

    Returns:
        list: The addresses, unique per value, in order of appearance.
    """
    return [address for text in _raw_texts(msg, name) for address in dict.fromkeys(_find_addresses(text, email_regex))]


def _is_cheap_for_address_parser(text: str) -> bool:
    """Whether the stdlib address parser (`email.utils.getaddresses()`, `parseaddr()`) handles *text* in reasonable time.

    It is linear for lists of addresses, but quadratic in the number of members of a group (`team: a, b, ...;`, members
    need no commas) and recursive for each nested group, so a long group takes minutes and deep nesting raises
    RecursionError, as do nested comments. A text without a colon has no group; otherwise its length bounds the members.

    Args:
        text: The value of an address field.

    Returns:
        bool: Whether the stdlib may parse it.
    """
    if max(text.count(':'), text.count('(')) > _MAX_ADDRESS_PARSER_NESTING:
        return False

    return ':' not in text or len(text) <= _MAX_ADDRESS_PARSER_GROUP_TEXT


def _getaddresses(values: list[str], email_regex: regex.Pattern[str]) -> list[tuple[str, str]]:
    """Return the (display name, address) pairs of header values like `email.utils.getaddresses()`.

    Values the stdlib address parser cannot handle in reasonable time (see `_is_cheap_for_address_parser()`) are searched
    for addresses by regex instead.

    Args:
        values: The values of an address field.
        email_regex: Pattern used to extract e-mail addresses.

    Returns:
        list: The (display name, address) pairs, in order.
    """
    # The stdlib parses the values joined by ", ", which is what has to be cheap.
    if _is_cheap_for_address_parser(', '.join(values)):
        return email.utils.getaddresses(values)

    logger.warning('Address header field too complex for the address parser, extracting the addresses by regex.')
    pairs: list[tuple[str, str]] = []
    for value in values:
        pairs.extend(('', address) for address in email_regex.findall(value))

    return pairs


def _address_values(msg: email.message.Message, name: str) -> list[str]:
    """The values of an address field, parsed as address lists.

    A field which the policy does not know as address field (`Delivered-To`) is parsed from its raw value as an address list, like `To`.
    Its decoded text would lose or repeat addresses: a display name which decodes to a special (`=?utf-8?Q?=3B?=` is ";"), a comment
    with "," or an obsolete route.

    Args:
        msg: An e-mail message object or MIME part.
        name: The name of the header field.

    Returns:
        list: The parsed values, in order.
    """
    header_factory = getattr(msg.policy, 'header_factory', None)
    if header_factory is None or issubclass(header_factory[name], email.headerregistry.AddressHeader):
        return msg.get_all(name, [])

    return [msg.policy.header_fetch_parse('to', value) for field_name, value in raw_items(msg) if field_name.lower() == name.lower()]


def addresses(msg: email.message.Message, name: str, email_regex: regex.Pattern[str], *, email_force_tld: bool) -> list[str]:
    """Return the e-mail addresses of a header field, lower-cased.

    Args:
        msg: An e-mail message object.
        name: The name of the header field.
        email_regex: Pattern used to extract e-mail addresses from values the stdlib cannot parse.
        email_force_tld: Only report addresses with a top level domain.

    Returns:
        list: The addresses, in order.
    """
    try:
        pairs = _getaddresses(_address_values(msg, name), email_regex)
    except eml_parser.constants.STDLIB_HEADER_ERRORS:
        pairs = email.utils.getaddresses(regex_addresses(msg, name, email_regex))

    found = []

    for _, address in pairs:
        if address == '':
            continue

        if email_force_tld and eml_parser.regexes.email_force_tld_regex.match(address) is None:
            continue

        found.append(address.lower())

    return found


def _first_mailbox_address(text: str, email_regex: regex.Pattern[str]) -> str:
    """The address a mail client shows as the sender for a *From* value the stdlib does not find it in, or an empty string.

    It is the last `<address>` of the first mailbox with an address, or the address without brackets if there is none. The text in front
    of it is the display name, whatever it looks like: `service@bank.example <evil@bad.example>` is sent by `evil@bad.example`.
    Quoted strings, comments and the name of a group are no addresses, unless there is no other one.

    Args:
        text: The value of the field.
        email_regex: Pattern used to extract e-mail addresses.

    Returns:
        str: The address as it is written, or an empty string.
    """
    comment_depth = 0
    in_brackets = without_brackets = ''

    for part in _MAILBOX_TOKEN_REGEX.findall(text):
        if part == '(':
            comment_depth += 1
        elif part == ')':
            comment_depth = max(comment_depth - 1, 0)
        elif comment_depth or part[0] in '"\\':
            continue
        elif part == ':':
            without_brackets = ''
        elif part in ',;':
            if in_brackets or without_brackets:
                break
        elif part[0] == '<':
            # White space is allowed around the "@" (RFC 5322 4.4), and mail clients decode an encoded word in the brackets.
            address = eml_parser.decode.rfc2047_decode(part)
            found = _find_addresses('@'.join(side.strip() for side in address.split('@')), email_regex)
            in_brackets = found[-1] if found else in_brackets
        elif not without_brackets:
            without_brackets = next(iter(_find_addresses(part, email_regex)), '')

    return in_brackets or without_brackets or next(iter(_find_addresses(text, email_regex)), '')


def sender(msg: email.message.Message, email_regex: regex.Pattern[str]) -> str | None:
    """Extract the address of the sender from the *From* header field, as mail clients show it.

    A defect is added to the message if the field is malformed or repeated: mail clients may then disagree about the sender.

    Args:
        msg: The message.
        email_regex: Pattern used to extract e-mail addresses.

    Returns:
        str: The lower-cased address (or the text of a valid field if it contains none), or None if the field is missing, empty or
            malformed without an address.
    """
    texts = _raw_texts(msg, 'from')
    if not texts:
        return None

    if len(texts) > 1:
        msg.defects.append(email.errors.InvalidHeaderDefect('The message has more than one From field.'))

    try:
        value = msg.get('from', '')
    except eml_parser.constants.STDLIB_HEADER_ERRORS:
        # e.g. https://bugs.python.org/issue27257
        value = None

    # A policy with a header factory returns a plain string for a value it did not parse.
    if isinstance(value, email.headerregistry.BaseHeader) or (value is not None and not hasattr(msg.policy, 'header_factory')):
        field = str(value).lower()
        if _is_cheap_for_address_parser(field):
            # The stdlib finds no address if there are several mailboxes or a group.
            return email.utils.parseaddr(field)[1] or _first_mailbox_address(field, email_regex) or field or None

    logger.warning('Field "from" is malformed, its sender is extracted by regex.')
    msg.defects.append(email.errors.InvalidHeaderDefect('The From field is malformed.'))
    return next(filter(None, (_first_mailbox_address(text, email_regex).lower() for text in texts)), None)


def sender_addresses(msg: email.message.Message, email_regex: regex.Pattern[str]) -> list[str]:
    """All different e-mail addresses a reader may see in the *From* header fields, also those in display names and comments.

    Args:
        msg: The message.
        email_regex: Pattern used to extract e-mail addresses.

    Returns:
        list: The lower-cased addresses, in order of appearance.
    """
    texts = map(eml_parser.decode.rfc2047_decode, _raw_texts(msg, 'from'))
    return list(dict.fromkeys(address.lower() for text in texts for address in _find_addresses(text, email_regex)))


def _decoded_values(msg: email.message.Message, name: str, raw_fields: list[tuple[str, str]]) -> list[str]:
    """The non-empty decoded values of the fields of one name, see `fields()`.

    Args:
        msg: An e-mail message object or MIME part.
        name: The name of the header field.
        raw_fields: The (name, raw value) pairs of the fields.

    Returns:
        list: The values, in order.
    """
    decoded_values = []

    try:
        for raw_name, raw_value in raw_fields:
            value = msg.policy.header_fetch_parse(raw_name, raw_value)
            if value:
                decoded_values.append(value)
    except eml_parser.constants.STDLIB_HEADER_ERRORS:
        # The values are shown as they are, with their encoded words decoded. 8-bit bytes are UTF-8 (RFC 6532) or U+FFFD, as in the
        # fields the stdlib parses: a guessed charset would show characters which are not in the message.
        logger.warning('Field "%s" cannot be parsed, its raw value is used.', name)
        raw_texts = (eml_parser.decode.encode_stored_text(value).decode('utf-8', 'replace') for _, value in raw_fields)
        return [eml_parser.decode.rfc2047_decode(text) for text in raw_texts if text]

    return decoded_values


def fields(msg: email.message.Message) -> dict[str, list[str]]:
    """Collect the decoded values of all header fields of a message, working around values the stdlib fails to parse.

    Args:
        msg: The message.

    Returns:
        dict: The non-empty values per lower-cased field name, the names in the order of their first occurrence.
    """
    # Group the raw header fields by lower-cased name in a single pass over the header list. Grouping case-insensitively keeps names
    # differing only in case (e.g. "X-Foo" and "x-foo") in one entry, and a stable order keeps the output independent of PYTHONHASHSEED.
    # Do not call get_all() per name here: each call scans the whole header list, which makes collection
    # quadratic in the number of header fields and lets a message with many small fields stall the parser.
    raw_fields_by_name: dict[str, list[tuple[str, str]]] = {}
    for raw_name, raw_value in raw_items(msg):
        raw_fields_by_name.setdefault(raw_name.lower(), []).append((raw_name, raw_value))

    header: dict[str, list[str]] = {}
    for name, raw_fields in raw_fields_by_name.items():
        if decoded_values := _decoded_values(msg, name, raw_fields):
            header[name] = decoded_values

    return header


def defects(msg: email.message.Message) -> list[str]:
    """The problems the stdlib found while parsing a message: the class name of each defect, with its description if it has one.

    Args:
        msg: The message.

    Returns:
        list: The defects, in order.
    """
    found = []

    for defect in msg.defects:
        # str() of most stdlib defects is empty, the class name identifies the problem.
        defect_name = type(defect).__name__
        found.append(f'{defect_name}: {defect}' if str(defect) else defect_name)

    return found


def authentication_results(header: dict[str, list[str]]) -> dict[str, list[str]]:
    """Extract the results of the e-mail authentication methods (SPF, DKIM, DMARC, ARC, ...) reported by the receiving servers.

    The headers *Authentication-Results* (RFC 8601) and *Received-SPF* (RFC 7208) are evaluated. Comments are ignored and
    so are properties like `header.d=` of a method. Note that these headers are only meaningful if they were added by
    a server you trust; a sender can forge them, and mail from outside of your infrastructure may carry anything.

    Args:
        header: The parsed headers (lower-cased names, list of values).

    Returns:
        dict: The results per method, in the order of occurrence, e.g. `{'spf': ['pass'], 'dkim': ['pass', 'fail']}`.
    """
    results: dict[str, list[str]] = {}

    for value in header.get('authentication-results', []):
        without_comments = eml_parser.decode.noparenthesis(str(value), ' ')
        for method, result in eml_parser.regexes.authentication_result_regex.findall(without_comments):
            results.setdefault(method.lower(), []).append(result.lower())

    for value in header.get('received-spf', []):
        spf_result = eml_parser.regexes.received_spf_regex.match(str(value))
        if spf_result is not None:
            results.setdefault('spf', []).append(spf_result.group(1).lower())

    return results
