"""This module contains various string import, check and parse methods."""

import datetime as dt
import decimal
import email
import email.errors
import email.header
import enum
import html
import html.entities
import json
import logging
import typing

import charset_normalizer
import dateutil.parser
import dateutil.tz
import regex

import eml_parser.regexes

#
# Georges Toth (c) 2013-2014 <georges@trypill.org>
# GOVCERT.LU (c) 2013-present <info@govcert.etat.lu>
#
# This program is free software: you can redistribute it and/or modify
# it under the terms of the GNU Affero General Public License as
# published by the Free Software Foundation, either version 3 of the
# License, or (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU Affero General Public License for more details.
#
# You should have received a copy of the GNU Affero General Public License
# along with this program.  If not, see <http://www.gnu.org/licenses/>.
#
#
# Functionality inspired by:
#   https://github.com/CybOXProject/Tools/blob/master/scripts/email_to_cybox/email_to_cybox.py
#   https://github.com/iscoming/eml_parser/blob/master/eml_parser.py
#
# Regular expressions and subject field decoding inspired by:
#   "A Really Ruby Mail Library" - https://github.com/mikel/mail (MIT)
#
# Known issues:
#  - searching for IPs in the e-mail header sometimes leads to false positives
#    if a mail-server (e.g. exchange) uses an ID which looks like a valid IP
#

logger = logging.getLogger(__name__)

default_date = '1970-01-01T00:00:00+00:00'
DEFAULT_DATE = dt.datetime.fromisoformat(default_date)
_DATEUTIL_DEFAULT = dt.datetime(1970, 1, 1)  # noqa: DTZ001
_LONE_SURROGATE_REGEX = regex.compile('[\ud800-\udfff]')
_NO_BYTE_SURROGATE_REGEX = regex.compile(r'[\ud800-\udc7f\udd00-\udfff]')

# The charset detection is slow, bodies larger than this are decoded with the declared charset only, even if that is wrong.
MAX_CHARSET_DETECTION_SIZE = 256 * 1024


def decode_field(field: str) -> str:
    """Try to get the specified field using the Header module.

    If there is also an associated encoding, try to decode the
    field and return it, else return a specified default value.

    Args:
        field: String to decode

    Returns:
        str: Clean encoded strings
    """
    try:
        _decoded = decode_header(field)
    except email.errors.HeaderParseError:
        return field

    decoded_parts = []

    for text, charset in _decoded:
        if isinstance(text, str):
            decoded_parts.append(text)
        elif charset is not None and charset != '':
            decoded_parts.append(decode_string(text, charset))
        else:
            # @TODO might be an idea to check with charset-normalizer here
            decoded_parts.append(text.decode('utf-8', 'replace'))

    return ''.join(decoded_parts)


def decode_body(data: bytes, charset: str | None) -> str:
    """Decode a text body without dropping undecodable bytes.

    Dropping bytes (the *ignore* error handler) glues the neighbouring characters together and can create indicators which are not in the message,
    e.g. `http://good<invalid byte>.evil.com` would become `http://good.evil.com`. Keeping the replacement character U+FFFD would make it part of
    URLs and e-mail addresses instead. Undecodable bytes are therefore replaced with a space, i.e. they act as a separator between indicators.

    Args:
        data: The body.
        charset: The charset declared in the Content-Type header. If it is missing or unknown, or if decoding with it
            loses bytes, the encoding is detected.

    Returns:
        str: The decoded body.
    """
    if charset is not None and charset != '':
        try:
            text = _redetect_if_damaged(data, data.decode(charset, 'replace'))
        except (LookupError, ValueError):
            logger.debug('Unknown charset "%s", trying to detect the encoding', charset, exc_info=True)
            text = decode_string(data)
    else:
        text = decode_string(data)

    # Some codecs (e.g. UTF-7, unicode_escape) decode to lone surrogates, which are no text either and cannot be encoded again.
    return _LONE_SURROGATE_REGEX.sub(' ', text.replace('\ufffd', ' '))


def encode_stored_text(text: str) -> bytes:
    """Encode text of a message as the stdlib parser stores it, i.e. with 8-bit bytes as the surrogates U+DC80 to U+DCFF.

    Other lone surrogates (e.g. of UTF-7 text) stand for no byte and cannot be encoded, they are replaced with U+FFFD.

    Args:
        text: The stored text.

    Returns:
        bytes: The bytes it stands for, other characters encoded as UTF-8.
    """
    return _NO_BYTE_SURROGATE_REGEX.sub('\ufffd', text).encode('utf-8', 'surrogateescape')


def _redetect_if_damaged(data: bytes, text: str) -> str:
    """Return the detected decoding of data instead of text, if text lost bytes (U+FFFD) because the declared charset is wrong.

    Declared charsets are often wrong (e.g. *us-ascii* for UTF-8 text). The detection is slow, so it is only run if needed and not for huge bodies.

    Args:
        data: The encoded text.
        text: *data* decoded with its declared charset.

    Returns:
        str: *text*, or the detected decoding of *data*.
    """
    damage = text.count('\ufffd')

    if not damage or len(data) > MAX_CHARSET_DETECTION_SIZE:
        return text

    detected = decode_string(data)

    return detected if detected.count('\ufffd') < damage else text


def decode_string(string: bytes, encoding: str | None = None) -> str:
    """Try anything possible to parse an encoded bytes string and return the result.

    We do this using the encoding hint, if this fails, we try to detect the correct
    encoding using the charset-normalizer module, if that failed we try utf-8 and as a
    last resort latin-1, which can decode any byte sequence and thereby always preserves
    the ASCII parts of the input.
    In any case we always return something.

    Args:
        string: The bytes string to be decoded.
        encoding: An optional encoding hint.

    Returns:
        str: A decoded form of the string.
    """
    if string == b'':
        return ''

    if encoding is not None:
        try:
            return string.decode(encoding)
        except (LookupError, ValueError):
            logger.debug('Unable to decode with the provided encoding hint "%s"', encoding, exc_info=True)

    best_match = charset_normalizer.from_bytes(string).best()

    if best_match is not None:
        return str(best_match)

    try:
        return string.decode('utf-8')
    except UnicodeDecodeError:
        logger.debug('Unable to detect the encoding, falling back to latin-1', exc_info=True)

    return string.decode('latin-1')


# A character reference as the stdlib `html.unescape()` finds it: numeric (decimal or hex) or named, the semicolon optional.
_CHARACTER_REFERENCE_REGEX = regex.compile(r"""&(#[0-9]+;?|#[xX][0-9a-fA-F]+;?|[^\t\n\f <&#;]{1,32};?)""")
_ASCII_ALNUM = frozenset('ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789')


class ReferenceContext(enum.Enum):
    """Where a text with character references is read, which decides which references are resolved (HTML tokenizer rules).

    Attributes:
        HTML: An HTML document or attribute.
        PLAIN_TEXT: A plain text, whose reader sees references as they are written.
    """

    # An HTML document: every reference, a numeric one and a legacy named one (`&copy`) also without semicolon, except a legacy named one
    # without semicolon in front of "=", a letter or a digit. Browsers leave that one in attribute values (`href="?a=1&section=2"`); in text
    # content they turn `?a=1&section=2` into `?a=1§ion=2`, which is never meant and is no indicator, so it is left there too.
    HTML = 'html'
    # Text which is not HTML: only complete references with a semicolon. Mail clients show them as written, so they are only there to hide
    # an indicator from a parser; a query string (`?a=1&section=2`) is left as it is.
    PLAIN_TEXT = 'plain-text'


def _numeric_reference(match: regex.Match[str], context: ReferenceContext) -> tuple[str, int] | None:
    """The character a numeric reference stands for and its end, or None if it is left as it is.

    Args:
        match: A match of `_CHARACTER_REFERENCE_REGEX`.
        context: Where the text is read.

    Returns:
        tuple: The character and the end of the reference in the text, or None.
    """
    if context is ReferenceContext.PLAIN_TEXT and not match.group(0).endswith(';'):
        return None
    base, digits = ('x', match.group(1)[2:]) if match.group(1)[1] in 'xX' else ('', match.group(1)[1:])
    # Any number of more than 8 significant digits is beyond U+10FFFF, and int() refuses decimal numbers of more than 4 300 digits.
    significant_digits = digits.rstrip(';').lstrip('0')[:8] or '0'
    # The stdlib applies the HTML rules for invalid code points (NUL, surrogates, C1 controls, beyond U+10FFFF).
    return html.unescape(f'&#{base}{significant_digits};'), match.end()


def _named_reference(text: str, match: regex.Match[str], context: ReferenceContext) -> tuple[str, int] | None:
    """The character(s) a named reference stands for and its end in *text*, or None if it is left as it is.

    Args:
        text: The text with the reference.
        match: A match of `_CHARACTER_REFERENCE_REGEX` in it.
        context: Where the text is read.

    Returns:
        tuple: The character(s) and the end of the reference in *text*, or None.
    """
    body = match.group(1)
    # A complete reference; the table also has the legacy names without semicolon, which are only resolved below.
    if body.endswith(';') and body in html.entities.html5:
        return html.entities.html5[body], match.end()

    if context is ReferenceContext.PLAIN_TEXT:
        return None

    # The longest legacy name (one without semicolon) the reference starts with, as browsers resolve it.
    for length in range(min(len(body), 32), 1, -1):
        name = body[:length]
        if name in html.entities.html5:
            end = match.start() + 1 + length
            if text[end : end + 1] == '=' or text[end : end + 1] in _ASCII_ALNUM:
                return None  # "?a=1&section=2" stays, see ReferenceContext.HTML
            return html.entities.html5[name], end
    return None


def decode_character_references(text: str, context: ReferenceContext) -> str:
    """Resolve the character references of a text once, the way a reader sees it in *context*.

    The result is never decoded again: a reference which is only formed by decoding (`&amp;#58;` gives `&#58;`) stays as it is,
    as browsers show it.

    Args:
        text: The text.
        context: Where the text is read.

    Returns:
        The decoded text.
    """
    if '&' not in text:
        return text

    pieces: list[str] = []
    position = 0
    for match in _CHARACTER_REFERENCE_REGEX.finditer(text):
        if match.group(1)[0] == '#':
            replacement = _numeric_reference(match, context)
        else:
            replacement = _named_reference(text, match, context)
        if replacement is not None:
            characters, end = replacement
            pieces += (text[position : match.start()], characters)
            position = end

    if not pieces:
        return text

    pieces.append(text[position:])
    return ''.join(pieces)


def normalize_attribute_url(value: str, *, unescape: bool = True) -> str:
    """Normalise the value of an HTML attribute containing an URL the way a browser does before using it.

    Character references are resolved, tabs and line feeds (which browsers drop from URLs anywhere) are removed and backslashes
    after the scheme are treated as slashes, so an obfuscated `ht&#9;tp:` followed by backslashes becomes a plain `http://` URL.

    Args:
        value: The raw attribute value, possibly with the opening quote.
        unescape: Resolve the character references (see `ReferenceContext.HTML`); False if this was done already.

    Returns:
        str: The normalised value.
    """
    if unescape:
        value = decode_character_references(value, ReferenceContext.HTML)

    value = value.translate(eml_parser.regexes.url_drop_chars_table)

    if eml_parser.regexes.url_backslash_scheme_regex.match(value) is not None:
        # Backslashes are treated like slashes up to the query string or fragment.
        end = min((pos for pos in (value.find('?'), value.find('#')) if pos != -1), default=len(value))
        value = value[:end].replace('\\', '/') + value[end:]

    return value


# The longest text of a date which is parsed. RFC 5322 limits a line to 998 characters, a date cannot be longer without a token which does
# not fit on a line (the date of a Received line is not bound by MAX_PARSED_HEADER_SIZE). dateutil takes time quadratic in the length of a
# run of digits: a million digits take 13 seconds.
MAX_DATE_TEXT = 998

_MONTHS = {name: number for number, name in enumerate(('jan', 'feb', 'mar', 'apr', 'may', 'jun', 'jul', 'aug', 'sep', 'oct', 'nov', 'dec'), start=1)}

# The zone names of RFC 5322 section 4.3 (and UTC, AST and ADT like the email module), in minutes east of UTC. Any other name, the military
# letters included, is to be taken as "-0000", i.e. UTC with an unknown local zone.
_ZONE_NAMES = {
    'ut': 0, 'utc': 0, 'gmt': 0, 'z': 0, 'ast': -240, 'adt': -180, 'est': -300, 'edt': -240, 'cst': -360, 'cdt': -300, 'mst': -420, 'mdt': -360,
    'pst': -480, 'pdt': -420,
}  # fmt: skip

# A date in the form of RFC 5322 section 3.3 and its obsolete forms of section 4.3, comments removed and whitespace collapsed. The numbers
# are matched with any number of digits and a sign, so that values out of range are recognised as such and not left to dateutil.
_RFC5322_DATE = regex.compile(
    r"""(?:[a-z]++\.?+\s?+,?+\s?+)?+
    (?P<day>[+-]?+\d++)\s?+(?P<month>[a-z]++)\.?+\s?+(?P<year>[+-]?+\d++)\s
    (?P<hour>[+-]?+\d++):(?P<minute>[+-]?+\d++)(?::(?P<second>[+-]?+\d++)(?:\.(?P<fraction>\d++))?+)?+
    (?:\s?+(?:(?P<offset>[+-]\d++)|(?P<zone>[a-z]++)))?+""",
    regex.ASCII | regex.IGNORECASE | regex.VERBOSE,
)

# The numeric offset at the end of a date in another form (e.g. ISO 8601), after the time and an optional zone name.
_TRAILING_OFFSET = regex.compile(
    r'\d:\d++(?::\d++(?:\.\d++)?+)?+\s?+(?:[a-z]++\s?+)?+[+-](?P<hours>\d++)(?::(?P<minutes>\d++))?+\Z', regex.ASCII | regex.IGNORECASE
)
_WHITESPACE_RUN = regex.compile(r'\s++')


def _dateutil_zone(name: str | None, offset: int | None) -> dt.tzinfo | None:
    """The time zone of a date parsed by dateutil: its numeric offset, else UTC for a zone name dateutil does not know.

    Without it, dateutil warns about unknown names (and announces it will raise in a future version), and it takes a name equal to the
    zone of the analysing machine (`time.tzname`, e.g. "CET") as that local zone, which made the result depend on the machine.

    Args:
        name: The name of the zone, if the date has one.
        offset: Its offset in seconds, if the date has one.

    Returns:
        datetime.tzinfo: The time zone, or None if the date has none.
    """
    if offset is not None:
        return dateutil.tz.tzoffset(name, offset)
    return None if name is None else dt.UTC


def _offset(hours: int, minutes: int) -> int | None:
    """The offset in minutes of a zone, or None if it cannot be one: RFC 5322 allows minutes 00 to 59, datetime less than 24 hours.

    Args:
        hours: The hours of the offset.
        minutes: The minutes of the offset.

    Returns:
        int: The offset in minutes, or None.
    """
    if minutes > 59 or hours > 23:
        return None
    return hours * 60 + minutes


def _rfc5322_year(year: str) -> int | None:
    """The year of a date as RFC 5322 reads it, or None for a sign, a single digit and years datetime cannot hold.

    Two digits 00-49 are 2000-2049, other two and three digit years are 1900 + year, four or more digits are taken as written.

    Args:
        year: The year as it is written.

    Returns:
        int: The year, or None.
    """
    if not year.isdigit() or len(year) < 2:
        return None
    number = int(year)
    if len(year) == 2:
        return number + (2000 if number < 50 else 1900)
    if len(year) == 3:
        return number + 1900
    return number if dt.MINYEAR <= number <= dt.MAXYEAR else None


def _rfc5322_date(match: regex.Match[str]) -> dt.datetime | None:
    """The date of a match of `_RFC5322_DATE`, or None if a part is out of the range of RFC 5322 (or datetime).

    Args:
        match: A match of `_RFC5322_DATE`.

    Returns:
        datetime.datetime: The date, or None.
    """
    year = _rfc5322_year(match['year'])
    if year is None or not all(match[part] is None or match[part].isdigit() for part in ('day', 'hour', 'minute', 'second')):
        return None

    if match['offset'] is not None:
        digits = match['offset'][1:]
        minutes = _offset(int(digits[:2]), int(digits[2:])) if len(digits) == 4 else None
        if minutes is None:
            return None
        zone = dt.timezone(dt.timedelta(minutes=-minutes if match['offset'][0] == '-' else minutes))
    else:
        zone = dt.timezone(dt.timedelta(minutes=_ZONE_NAMES.get((match['zone'] or 'utc').lower(), 0)))

    hour, minute = int(match['hour']), int(match['minute'])
    second = int(match['second'] or 0)
    # 60 is a leap second, which datetime cannot hold.
    second = 59 if second == 60 else second
    microsecond = int(match['fraction'][:6].ljust(6, '0')) if match['fraction'] else 0

    try:
        return dt.datetime(year, _MONTHS[match['month'][:3].lower()], int(match['day']), hour, minute, second, microsecond, tzinfo=zone)
    except (OverflowError, ValueError):
        # a day the month does not have, or a time out of range (OverflowError if a part exceeds a C int)
        return None


def robust_string2date(line: str) -> dt.datetime:
    """Parses a date string to a datetime.datetime object using different methods.

    It is guaranteed to always return a valid datetime.datetime object.
    Comments are removed and whitespace is collapsed first. A date in the form of RFC 5322 (also its obsolete forms) is read with the rules
    of RFC 5322: a part out of range (e.g. minutes 60 in the zone, an offset of 24 hours or more, 31 February, a one digit year) makes it
    invalid, a leap second 60 is taken as 59. Other forms are parsed by dateutil (missing parts of the date are taken from 1970-01-01 and
    not from the current date), but a numeric offset at the end must be in range as well. Texts longer than `MAX_DATE_TEXT` and texts with
    digits other than ASCII digits are invalid. For an invalid date a datetime.datetime object representing "1970-01-01 00:00:00 +0000" is
    returned. In case there is no timezone information in the parsed date, we set it to UTC.

    Args:
        line: A string which should be parsed.

    Returns:
        datetime.datetime: Returns a datetime.datetime object.
    """
    date_ = _parse_date(_WHITESPACE_RUN.sub(' ', noparenthesis(line, ' ')).strip())

    if date_ is None:
        return DEFAULT_DATE

    if date_.utcoffset() is None:
        return date_.replace(tzinfo=dt.UTC)

    return date_


def _parse_date(text: str) -> dt.datetime | None:
    """The date of a text without comments and with collapsed whitespace, see `robust_string2date()`; None if it is no valid date.

    Args:
        text: The text of the date.

    Returns:
        datetime.datetime: The date, or None.
    """
    if text == '':
        return None

    if len(text) > MAX_DATE_TEXT:
        logger.warning('Date of %d characters is longer than %d characters, it is not parsed.', len(text), MAX_DATE_TEXT)
        return None

    # int() and dateutil read digits of any script, which no date format uses.
    if any(char.isdigit() and not char.isascii() for char in text):
        return None

    if (match := _RFC5322_DATE.fullmatch(text)) is not None and match['month'][:3].lower() in _MONTHS:
        return _rfc5322_date(match)

    return _dateutil_date(text)


def _dateutil_date(text: str) -> dt.datetime | None:
    """The date of a text in another form than RFC 5322 (e.g. ISO 8601) parsed by dateutil, or None if it is no valid date.

    Args:
        text: The text of the date.

    Returns:
        datetime.datetime: The date, or None.
    """
    if (offset := _TRAILING_OFFSET.search(text)) is not None:
        digits = offset['hours'] + (offset['minutes'] or '')
        if len(digits) != 4 or _offset(int(digits[:2]), int(digits[2:])) is None:
            return None

    try:
        # dateutil takes missing parts (e.g. the year) from the current date by default, which would make the
        # result depend on the time of the analysis. Use a fixed default instead.
        date_ = dateutil.parser.parse(text, default=_DATEUTIL_DEFAULT, tzinfos=_dateutil_zone)
        # raises for an offset datetime cannot hold (a zone name with an offset of 24 hours or more)
        date_.utcoffset()
    except (AttributeError, ValueError, OverflowError, decimal.InvalidOperation):
        return None

    return date_


def json_serial(obj: object) -> str:
    """JSON serializer for objects not serializable by default json code.

    Supported are datetime objects (exported as ISO 8601 strings, converted to UTC if timezone aware and possible) and
    ASCII bytes objects, i.e. the base64 encoded attachment data added by the *include_attachment_data* option.

    Args:
        obj: The object to serialize.

    Returns:
        str: The string representation of the object.

    Raises:
        TypeError: If the type of the object is not supported.
        UnicodeDecodeError: If a bytes object is not ASCII, i.e. not base64.
    """
    if isinstance(obj, dt.datetime):
        if obj.tzinfo is not None:
            try:
                return obj.astimezone(dt.UTC).isoformat()
            except OverflowError:
                # Dates close to datetime.min/max (e.g. 9999-12-31 23:59:59 -0500) can not be converted to UTC.
                logger.debug('Unable to convert "%s" to UTC, exporting it with its original offset', obj, exc_info=True)

        return obj.isoformat()

    if isinstance(obj, bytes):
        return obj.decode('ascii')

    raise TypeError(f'Type not serializable - {type(obj)!s}')


def export_to_json(parsed_msg: dict[str, typing.Any], sort_keys: bool = False) -> str:  # noqa: FBT001, FBT002 - public API
    """Function to convert a parsed e-mail dict to a JSON string.

    Args:
        parsed_msg: The parsed e-mail dict which is the result of
            one of the decode_email functions.
        sort_keys: If True, sorts the keys in the JSON output.
            Default: False.

    Returns:
        str: Returns the JSON string.
    """
    return json.dumps(parsed_msg, default=json_serial, sort_keys=sort_keys, indent=2)


def rfc2047_decode(value: str | email.header.Header) -> str:
    """Use the standard library decode_header function for decoding RFC2047 encoded values.

    Args:
        value: The value to be decoded, a compat32 `email.header.Header` object for values with 8-bit bytes.

    Returns:
        str: Decoded string, or the value as is if an encoded word cannot be decoded (e.g. invalid base64).
    """
    if not value:
        return ''

    try:
        fragments = decode_header(value)
    except email.errors.HeaderParseError:
        logger.warning('RFC2047 encoded word cannot be decoded, keeping the value as is: %r', value)
        return str(value)

    return ''.join(_decode_rfc2047_fragment(fragment, charset) for fragment, charset in fragments)


def _decode_rfc2047_fragment(fragment: str | bytes, charset: str | None) -> str:
    """Decode one fragment returned by `decode_header()`, see `rfc2047_decode()`.

    Args:
        fragment: The text or the bytes of the fragment.
        charset: The declared charset, None for text which is not encoded.

    Returns:
        str: The decoded text.
    """
    if isinstance(fragment, str):
        # decode_header returns str (not bytes) for fragments which did not
        # need RFC2047 decoding, e.g. when the whole value is plain ASCII.
        return fragment

    if charset is None:
        return fragment.decode('ascii', errors='replace')

    try:
        return fragment.decode(charset, errors='replace')
    except (LookupError, ValueError):
        # Unknown charset name, e.g. "=?foo-bar?q?x?=", or one which cannot replace errors (idna). Never fail on attacker controlled input.
        logger.debug('Unknown charset "%s" in RFC2047 encoded word, trying to detect the encoding', charset, exc_info=True)
        return decode_string(fragment)


class _NextOccurrence:
    """The next occurrence of a substring at or after a position, for positions which never decrease: each part of the text is searched once.

    Args:
        text: The text to search.
        substring: The substring to find.
    """

    def __init__(self, text: str, substring: str) -> None:
        self._text = text
        self._substring = substring
        self._found = text.find(substring)

    def at_or_after(self, position: int) -> int:
        """Position of the next occurrence at or after *position* (not before the previous query), or -1.

        Args:
            position: Where the search starts.

        Returns:
            int: The position of the occurrence, or -1.
        """
        if self._found != -1 and self._found < position:
            self._found = self._text.find(self._substring, position)

        return self._found


def _split_encoded_words(text: str) -> list[str]:
    """Split a text at its RFC 2047 encoded words like `email.header.ecre.split()`, in linear time.

    The result is the text in front of the first encoded word, then charset, encoding, encoded text and the text up to the next
    encoded word for each. An encoded word is `=?charset?encoding?encoded?=`: the charset runs up to the first "?" (it may contain
    a line feed), the encoding is one of "qQbB", and the encoded text runs up to the first "?=" before the next line feed. The
    regular expression of the stdlib finds the same words, but it searches to the end of the line from every "=?" without a
    closing "?=", which is quadratic in their number.

    Args:
        text: The text to split.

    Returns:
        list: The parts of the text, 4 * n + 1 for n encoded words.
    """
    parts: list[str] = []
    closings = _NextOccurrence(text, '?=')
    line_feeds = _NextOccurrence(text, '\n')
    text_start = 0
    start = text.find('=?')

    while start != -1:
        charset_end = text.find('?', start + 2)
        if charset_end == -1:
            break

        closing = closings.at_or_after(charset_end + 3)
        line_feed = line_feeds.at_or_after(charset_end + 3)
        is_word = text[charset_end + 1 : charset_end + 2] in ('q', 'Q', 'b', 'B') and text[charset_end + 2 : charset_end + 3] == '?'

        if not is_word or closing == -1 or (line_feed != -1 and line_feed < closing):
            # A word starting later has its charset end no earlier, so the positions asked from closings and line_feeds never decrease.
            start = text.find('=?', start + 1)
            continue

        parts.extend((text[text_start:start], text[start + 2 : charset_end], text[charset_end + 1], text[charset_end + 3 : closing]))
        text_start = closing + 2
        start = text.find('=?', text_start)

    parts.append(text[text_start:])
    return parts


def decode_header(value: str | email.header.Header) -> list[tuple[bytes | str, str | None]]:
    """Split a header value into its encoded words and the text between them, like `email.header.decode_header()`, in linear time.

    The stdlib function is quadratic in the number of encoded words (it removes the parts from the front of a list and
    concatenates the bytes of consecutive words one at a time), so a megabyte of encoded words in a subject takes minutes.
    This is the same algorithm with the same result; each encoded word is still decoded by the stdlib function.

    Args:
        value: The header value, or a compat32 `email.header.Header` object.

    Returns:
        list: The (text, charset) pairs, see `email.header.decode_header()`.

    Raises:
        email.errors.HeaderParseError: If an encoded word cannot be decoded, e.g. invalid base64.
    """
    if isinstance(value, email.header.Header):
        return typing.cast('list[tuple[bytes | str, str | None]]', email.header.decode_header(value))

    if len(_split_encoded_words(value)) == 1:
        return [(value, None)]

    # (text, encoding, charset) per word, unencoded text with None as encoding and charset
    words: list[tuple[str, str | None, str | None]] = []
    for line in value.splitlines():
        parts = _split_encoded_words(line)
        for index in range(0, len(parts), 4):
            unencoded = parts[index].lstrip() if index == 0 else parts[index]
            if unencoded:
                words.append((unencoded, None, None))
            if index + 1 < len(parts):
                words.append((parts[index + 3], parts[index + 2].lower(), parts[index + 1].lower()))

    # White space between two encoded words is dropped.
    kept_words = []
    for index, word in enumerate(words):
        between_encoded_words = 0 < index < len(words) - 1 and bool(words[index - 1][1]) and bool(words[index + 1][1])
        if not (between_encoded_words and word[0].isspace()):
            kept_words.append(word)

    # Consecutive words of the same charset are joined, the unencoded ones with a space.
    runs: list[tuple[str | None, list[bytes]]] = []
    for text, encoding, charset in kept_words:
        if encoding is None:
            data = bytes(text, 'raw-unicode-escape')
        else:
            data = typing.cast('bytes', email.header.decode_header(f'=?{charset}?{encoding}?{text}?=')[0][0])

        if runs and runs[-1][0] == charset:
            runs[-1][1].append(data)
        else:
            runs.append((charset, [data]))

    return [((b' ' if charset is None else b'').join(chunks), charset) for charset, chunks in runs]


def noparenthesis(line: str, replacement: str = '') -> str:
    """Remove nested parentheses, until no pairs of matching parentyheses are present.

    Args:
        line: Input text to search in for parentheses.
        replacement: Inserted in place of every removed pair, e.g. a space so that the text around it is not glued together.

    Returns:
        str: Return a string with all text in matching parentheses removed. For example,
        noparenthesis('a((b)c(d') == 'a(c(d'
    """
    fragments: list[list[str]] = [[]]
    for ch in line:
        if ch == '(':
            fragments.append([ch])
        else:
            fragments[-1].append(ch)
        if ch == ')' and len(fragments) > 1:
            fragments.pop()
            fragments[-1].append(replacement)
    return ''.join(ch for w in fragments for ch in w)
