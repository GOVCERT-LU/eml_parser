<!-- Generated from CHANGELOG.md by scripts/sync_docs.py (prek hook sync-docs), do not edit. -->

# Changelog
All notable changes to this project will be documented in this file.

This project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]
### Fixes
- Fix a failure of libmagic to determine the mime type of an attachment aborting the parse with an `AttributeError` or a `ValueError`. The attachment is reported without `mime_type` and `mime_type_short`.
### Changes
- Internal functions take their boolean parameters by keyword only (`headers.addresses()`, `attachments.describe()`, `decode.normalize_attribute_url()`, `hosts.HostValidator`, `indicators.IndicatorFinder`, ...). The API of `EmlParser` and `decode.export_to_json()` is unchanged, and so is the result.
- A header field which cannot be parsed is logged as a warning, not as an error, like the other malformed values.
- New dependency `typing-extensions` on Python 3.11 only, for `override`.
- The license is declared as the SPDX expression `AGPL-3.0-or-later` in the package metadata (PEP 639), instead of a text and a classifier.
### Development
- Types are checked with ty, docstrings with pydoclint, both as prek hooks; the configuration of mypy is kept for now. Coverage is measured with pytest-cov. All rules of ruff are enabled, except for the ignored ones.

## [v4.7.4]
**Security notice:** versions 3.0.0 to 4.7.3 (older ones were not tested) can be stopped by a single small crafted message. `decode_email()` and `decode_email_bytes()` raise an uncaught exception with default options, so no result is returned and the indicators in that message are not extracted; an application which does not handle the exception can stop. Other messages are not affected, and no data is disclosed or modified. Upgrading is recommended for everyone who parses mail from untrusted senders.
### Security
- Fix malformed values aborting the parse with an exception (found by mutating real mails; the versions are those tested, older ones than v3.0.0 were not):
  - a numeric character reference of more than 4 300 decimal digits (`&#999...;`) in a text part, `ValueError` (since v4.7.1). It is U+FFFD now, as in browsers, and leading zeros are ignored;
  - more than about 500 nested comments (`(((...`) in `Content-Type`, `Content-Disposition`, `Content-Transfer-Encoding`, `MIME-Version` or `Message-ID`, or more than 4 096 closed ones in an address field, `RecursionError` (v3.0.0 and later);
  - `From`, `To`, `Cc` or `Delivered-To` with a value like `, .@` on Python 3.11, `TypeError` (v3.0.0 and later);
  - an encoded word which decodes to a lone surrogate in `Delivered-To`, `KeyError` (v3.0.0 and later, except v4.7.0), or next to one with the charset `idna` in `Cc` or `Delivered-To`, `UnicodeError` (v3.0.0 and later);
  - an encoded word with a NUL in its charset in `Subject`, `ValueError` (v3.0.0 and later);
  - a `Content-Type` parameter with a section number of more than 4 300 digits (`name*999...=x`), `ValueError` (v3.0.0 and later). Numbers of more than 640 digits are cut to that length;
  - a multipart part which cannot be split and whose text decodes to a lone surrogate (UTF-7), `UnicodeEncodeError` (since v4.7.0);
  - an attached message with a header field the stdlib cannot write again: an encoded line break next to an 8-bit byte in an address field, `ValueError` (v3.0.0 and later), a line separator such as `\x1d` on Python 3.11, `HeaderParseError` (since v4.1.0), or nested comments, `RecursionError`. The header fields of such a message are written as they are now.
### Added
- `header.from_addresses`: all addresses in the `From` fields in order of appearance, also those in display names and comments. It is only present if they are not just the sender in `header.from`.
- `header.defect` reports a malformed `From` field and more than one `From` field, mail clients may disagree about the sender of such a message.
### Fixes
- Fix `header.from` being the display name instead of the sender for a malformed `From` field: `service@bank.example <evil@bad.example>` was reported as sent by `service@bank.example`, mail clients show `evil@bad.example`. It is now the last `<address>` of the first mailbox, as in Thunderbird, also with an unterminated quote, an unclosed bracket, text after the address, an encoded address, nested comments, a group, or a field too long to be parsed.
- Fix addresses in malformed address fields being cut at a byte which cannot be decoded (`evil@b` for `evil@b\xe0d.example`) or missing if they are not ASCII, and the address in brackets missing in a group (`g: a@b.example <c@d.example>;`).
- Fix `header.header` holding only the first address of a `From` field the stdlib address parser fails on, or no `from` at all if there was none: `From: "Name <a@example.com> <b@example.net>` (missing quote) was shown as `a@example.com`, so `b@example.net` was nowhere in the header of the result. The value is shown completely now, as it already was for the other fields.
### Changes
- The exceptions the stdlib raises for malformed header values are defined once (`constants.STDLIB_HEADER_ERRORS`) and handled in one way, instead of by a different list and fallback in each place. In fields the stdlib fails on, encoded words are decoded and 8-bit bytes are read as UTF-8 or shown as U+FFFD, as in other fields. On 3 182 real mails the result differs for 12, only in `from`, `from_addresses` and `defect` of the header.
- Remove the unused `regexes.email_regex_rfc2047` and `headers.compat32_values()`.
### Tests
- Regression tests for all of the above, a property test for addresses in front of the sender and scaling tests for long `From` fields.

## [v4.7.3]
### Fixes
- Fix a date with a day, hour, minute or second of 2^31 or more (`Sun, 01 Jun 2025 99999999999:00:00 +0000`) in the Date field of the message or of a text part, or in a Received line, aborting the parse with an `OverflowError` (all versions since v1.12.0 and most earlier ones; vulnerability report by Chris Purcell (L3Digital LLC), @chrisdpurcell, thanks): datetime raises it instead of a `ValueError` for numbers which do not fit a C int. Such a date is now invalid, like any other with a part out of range: the default date in `date`, no date in a Received line.
### Tests
- Dates: cases and property tests for parts beyond a C int, in the Date field of the message and of a text part and in a Received line.

## [v4.7.2]
### Fixes
- Fix a date with a UTC offset of 24 hours or more (`+2400`, `-9999`) in the Date field or a Received line aborting the parse with a `ValueError` (since v4.2.0; vulnerability report by @zohuyhieuzo03, thanks): the email module rejects such an offset, dateutil accepts it, and the datetime raises when its offset is read. Such a date is now invalid: the default date in `date`, no date in a Received line.
- Fix long dates in Received lines taking time quadratic in the length of a run of digits (all versions): the date of a Received line is not bound by `MAX_PARSED_HEADER_SIZE`, and dateutil took 13.1 s for a date of a million digits (measured on master after v4.7.1, 13.3 s on v4.1.0, 14.7 s on v3.0.6). Dates longer than a line of RFC 5322 (998 characters, `decode.MAX_DATE_TEXT`, comments removed and whitespace collapsed) are invalid without being parsed: 0.09 s for the whole message.
- Fix header fields being parsed again on every access by the parser in messages with more than 1 024 distinct header values (all versions; before v4.2.1 in every message): the stdlib parses a value on every access, and the process-wide cache of 1 024 parsed values added in v4.2.1 only covered messages with fewer values (v4.7.1, 8 000 Received fields: 3 stdlib parses per field, 1.76 s CPU, 241 MiB peak). The parsed values are now cached for one parse of a message only: one parse per field, 0.55 s, 128 MiB. The output is unchanged on `samples/`.
- Fix the header cache keeping memory between messages (since v4.2.1): it held the parse trees of the last 1 024 values, about 125 times the size of a value, so five crafted mails of about 2 MiB left about 1 GiB held in the process after their parse. Nothing is kept between messages now. Messages with values repeated across many mails are parsed again in each mail: measured +10 % CPU on one pass over `samples/`, +54 % on 2 000 synthetic mails with repeated values.
### Changes
- Dates are read by the rules of RFC 5322 (`decode.robust_string2date()`), a part out of range makes the date invalid (the default date):
  - zone minutes 60 to 99 (`+0099` was `+01:39`) and other numeric offsets out of range (`-00:60` and `UTC-2400` were taken as UTC);
  - three digit years are 1900 + year (`999` was 0999), four digit years are taken as written (`0001` was 2001), one digit and signed years are invalid (`-1` was 2000 with an offset of `-00:01`);
  - the leap second 60 is taken as 59 (the date was invalid);
  - digits of other scripts make a date invalid (a year in Arabic-Indic digits was 2000 in the Date field and 2025 in a Received line);
  - the Date field is read from its raw value: the header class of the email module rewrote the value before.
- On a corpus of 517 401 real mails, 271 dates change, all of them four digit years `0001` and `0002` written by a client for 2001 and 2002, which are now taken as written; no other value changes.
- The private `CustomPolicy._fetch_fixed_header` is no longer an `lru_cache`, so its `cache_clear()` and `cache_info()` are gone. The cache for one parse is `policy.parsed_header_cache()`, used by `EmlParser.decode_email_bytes()`.
### Tests
- Dates: a case table of RFC 5322 dates and values out of range, property tests for dates with a part out of range and for every four digit zone, and the scaling shape `header-value-received-date-digits`.
- The scaling tests measure the header cache as it is used in production (no unbounded cache any more); new shape `header-fields-received-around-1024` and unit tests for one parse per field and no state between messages.

## [v4.7.1]
### Fixes
- Fix indicators written with HTML character references in the text of a body not being reported (all versions; the fix of CVE-2026-55618 in v3.0.2 only covered dots in an URL which was found as such; vulnerability report by @lanjianchun, thanks): references were only decoded in matches of the URL pattern and in attribute values, so `https&#58;&#47;&#47;phishing&#46;example&#46;com/login`, `www.phishing&#46;example&#46;com`, `user&#64;example.com` or `198&#46;51&#46;100&#46;7` in a text/html or text/plain part gave no URL, domain, address or IP address, and partly encoded ones gave fragments (`user@phishing&#46;example&#46;com` the address `user@phishing`, `p&#1072;ypal.com` the domain `ypal.com`). Every text part is now decoded once, as its reader sees it, before the indicators are searched (`decode.decode_character_references()`, `IndicatorFinder.rendered_text()`):
  - an HTML part (`text/html`, XHTML, SVG, HTA, also as attachment) by the rules of browsers, except that a legacy named reference without `;` in front of `=`, a letter or a digit is kept, as browsers do in attribute values (`?id=1&section=2`);
  - other text only with complete references (with `;`): mail clients show references as written, so they are only there to hide the text from a parser;
  - the values of HTML attributes (`href`, `src`, ...) are found in the text as written and decoded by the rules for attribute values;
  - nothing is decoded twice: `&amp;#58;` is shown, and searched, as `&#58;`. The address pattern does not end an address at an encoded dot left in the text, like the domain pattern.
  Tested with a table of 35 cases (encodings, double encoding, query strings, ordinary text), each in an HTML and a plain text part, and with property-based tests. On a large private corpus 3 domains and 1 address hidden by references are found now and 1 address fragment is gone, besides the query strings of the next entry.
- Fix query strings of URLs being mangled (all versions checked, v3.0.1 to v4.7.0): `html.unescape()` decoded legacy named references without `;` in URLs found in text and in attribute values, so `?id=1&section=2&region=eu` was reported as `?id=1§ion=2®ion=eu` and `&current_row=` as `¤t_row=`. They are reported as written now; on a large private corpus 1 389 URLs change this way.
- Fix a domain or IP address being reported from the digits of a character reference which is shown as written (since v4.4.0): in plain text `p&#97ypal.com` gave the domain `97ypal.com` and `&#X30.example.com` the domain `x30.example.com`. Text next to such a reference is still reported (`evil.example.com&#1`).
- Fix links without scheme starting with `www` right after a tag or an opening bracket being reported as domain only, without their path (all versions checked): `<p>www.example.com/login</p>`, `(www.example.com/login)`, `<www.example.com/login>`. On a large private corpus 182 such links in 129 mails are reported now.
- Fix addresses in URLs (all versions checked). The local part of an address may contain `/`, `?` and `=`, so an address in the query of an URL was reported with the URL in front of it (`//www.example.com/unsubscribe.asp?email=jane@example.org`), and the login part of an URL as an address (`pw@evil.example.com` for `https://user:pw@evil.example.com/`, `//www.bank.example@evil.example` for `http://www.bank.example@evil.example/`). The address after the URL is reported now; the login part of an URL with scheme is no address (the URL and its host are reported); `user:password@host:port/path` is reported as a link without scheme. A local part with `/`, `?`, `&` or `=` alone stays an address (VERP/SRS, Lotus Notes); one with a path and a query (`a/b?c`), valid by RFC 5322 but not used, is read as URL. On a large private corpus 3 649 such values in 3 287 mails are replaced by 2 249 addresses; 65 of the values were logins of `http://` and `ftp://` URLs. Like any address, one taken from an URL is only checked for a known suffix with `email_force_tld` or `domain_force_tld`.
- Fix `Delivered-To` losing or repeating addresses (all versions checked): it is no address field for the stdlib and was parsed from its decoded text, so a display name which decodes to a special (`=?utf-8?Q?=3B?= <victim@example.org>`), a comment with `,` or an obsolete route lost or repeated addresses. It is parsed like `To` now; the value in `header.header` is unchanged.
- Fix dates parsed by dateutil depending on the time zone of the analysing machine (all versions checked): a zone name equal to the local zone (`time.tzname`, e.g. `CET`) was taken as that zone (`+01:00` on a machine in CET, `+00:00` on one in UTC). A zone name dateutil does not know is UTC now on every machine, as it was before on a machine in UTC, and dateutil no longer warns about it (`UnknownTimezoneWarning`, which announces an exception in a future version).
### Changes
- `IndicatorFinder.find()` and `IndicatorFinder.find_urls()` take `html=` (default `False`, the rules for plain text). New: `IndicatorFinder.rendered_text()`, `decode.decode_character_references()`, `decode.ReferenceContext`, `mime.is_html_part()` and `BodyPart.html`. `decode.normalize_attribute_url()` takes `unescape=`, and `IndicatorFinder.clean_url()` no longer decodes character references.
### Tests
- Add property-based tests (Hypothesis, new test dependency) for indicators in bodies (character references, transfer encodings, multipart/alternative, attribute values, addresses in URLs) and for header fields (address lists, spoofed display names, encoded words, dates, `Received`, `Authentication-Results`, RFC 2231 file names). They are marked `property` and skipped unless pytest runs with `--run-property`; CI runs them in a step of their own with 100 examples per test (1 000 with `--run-slow`, 5 000 with `HYPOTHESIS_PROFILE=deep`).
- Add scaling shapes for character references, addresses in URLs and URL logins.

## [v4.7.0]
### Fixes
- Fix URLs whose host has a long non-ASCII label of distinct code points (`http://<1 000 CJK characters>.xn--p1ai/`) taking quadratic time to parse (since v4.6.0; vulnerability report by @jaksdy, thanks): the stdlib punycode codec, used to convert the host to its ASCII form, scans the whole label once per distinct code point, so each such URL took 0.15 s and 100 of them in a 400 KB plain text body 9 s. `hosts.punycode()` computes the same encoding in O(n log n) (0.2 s for that body); the reported URLs and domains are unchanged.
- Fix the warning for a gateway of `pconf['byhostentry']` found more than once in a `Received` line being added as a nested list (`['Duplicate SMTP by entrypoint']`) instead of a string to `header.received[].warning`.
- Fix `EmlParser` adding the keys `whiteip` and `whitefor` to the `pconf` dict of the caller. The dict is only read now; missing keys mean no whitelisting, as before.
- Fix whitelisted IP addresses (`pconf['whiteip']`) being matched by notation: in `Received` lines the address was compared as written, in the body in its normalised form, so `2001:db8:0:0::1` or `::ffff:192.0.2.1` was not recognised as the whitelisted `2001:db8::1` or `192.0.2.1`, and an entry written in upper case never matched. Addresses are compared as IP addresses now (zone index ignored, IPv4-mapped IPv6 addresses as their IPv4 address); entries are still compared as given too. A `whiteip` given as a string instead of a list no longer makes the parser raise `TypeError`.
- Fix `header.received_email` containing the domains of the addresses instead of the addresses when `email_force_tld` is set. The recipients of the `for` part of a line are left out, as without `email_force_tld`; this comparison never matched a domain before.
- Fix inputs whose parse time grows quadratically with their length (found by fuzzing for slow inputs, all present in v4.6.0):
  - address header fields (`From`, `To`, `Cc`, ...) with a group (`team: a, b, ...;`): the stdlib address parser is quadratic in the members of a group and recurses for each nested group, so 2 MB took 11 s and about 1 000 nested groups raised `RecursionError`. Values with a colon longer than 32 KiB or with more than 500 colons are searched for addresses by regex instead; lists without a group are parsed as before at any length;
  - `Content-Type` and `Content-Disposition` values with many parameters: the stdlib parses them on every access, quadratic in their number, so 4 MB took almost 4 minutes. Values longer than 32 KiB are cut at the last parameter before that length (logged);
  - header values with many RFC 2047 encoded words, e.g. in the subject: `email.header.decode_header()` is quadratic in their number, and its pattern searches to the end of the line from every encoded word without a closing `?=` (200 000 characters of such words took 22 s). `decode.decode_header()` is a linear version of the same algorithm with the same result (each encoded word is still decoded by the stdlib), used by `decode_field()` and `rfc2047_decode()`; 1.6 MB take less than a second;
  - `regexes.unc_regex` backtracked label by label over a long host name without a share (`\\1.1.1...`); its host labels are matched possessively now (same matches).
- Fix URLs being cut at valid characters (since v0.5): after an URL was found and validated, everything from the first `'`, `,`, `"`, `)`, `}`, `\` or space was dropped, and the remainder was reported without validating it again. `http://en.wikipedia.org/wiki/Foo_(bar)` was reported as `http://en.wikipedia.org/wiki/Foo_(bar`, `http://example.com/a,b/c` as `http://example.com/a`, and the same in HTML attributes, whose quotes mark the end of the URL; some cuts gave nonsense such as `http://[v1.a` or `3D`. Now:
  - the value of an HTML attribute (`href`, `src`, ...) is the URL a browser takes: character references decoded once, up to its closing quote (white space, `"`, `<` and `>` included: `href="http://example.com/a b"` gives `http://example.com/a b`, `?email=<email>` stays), without control characters and spaces at its ends;
  - the values of HTML attributes are searched in the whole body instead of in slices of it, so a link whose tag or value crosses the boundary of a slice is no longer lost or cut (depending on its position, about one in five scheme-less links and values with white space were);
  - an URL in text keeps commas in its path and query, `|`, `^`, balanced parentheses and braces and apostrophes between letters or digits (`it's`), which browsers accept (`http://199.97.97.79/IMDS|PMADJN0|index` was cut after `IMDS|`); it ends at white space, `"`, `<`, `>`, a backslash, a comma in front of the path, a closing parenthesis or brace without an opening one in the URL (`(see http://example.com/x)`) or another apostrophe (`'http://a.example/x','http://b.example/y'` gives both URLs). Sentence punctuation at its end (`.,;:!`) is not part of it (`Visit http://example.com.`);
  - an URL in an attribute value which the text search sees only in part (up to a space, or past the quote) is reported once, as the attribute URL; other URLs in the value are still reported themselves, so a missing closing quote or a second URL in a value hides none;
  - the reported URL is the one which is validated. Its host must be one browsers accept as written (no `|`, `^`, white space, ...; an IP address in brackets); a percent-encoded host is accepted whatever it decodes to, as it is the obfuscation of an address (`http://www.example.com%40%77%77%77.evil.example/`, whose domains are reported). A value without a scheme is a `host/path` only if it starts with a DNS name (no `3D"mailto:..."` from undecoded quoted-printable). The host of a `mailto:` URL is the domain of its first address. A fragment such as `http://64.57.207.` no longer gives the made-up address `64.57.0.207`;
  On a corpus of 3 200 mails 115 URL lists change, all of these kinds, in the same order; the `uri_hash` of such URLs changes accordingly.
- Fix 8-bit text in a multipart part without a usable boundary being lost: when such a part was repaired (split at the boundary found in it), its content was taken as decoded by the stdlib with the charset of the multipart part, or as ASCII without one, so `Grüße http://bücher.example/` became `Gr\ufffd\ufffd...` in the body, the host of the URL was lost, and file names and the content of attachments were mangled (their hashes were not the hashes of the attachment). The repaired part is parsed from its bytes now, each sub-part is decoded with its own charset, and the result is the same as for a well-formed multipart.
- Fix the hash of an attached message (`message/rfc822`) changing on every run if the message contains a multipart part without a boundary: the stdlib invents a random boundary when it serializes such a part. The boundary is derived from the content now.
- Fix `decode.rfc2047_decode()` raising `email.errors.HeaderParseError` for an encoded word with invalid base64 (e.g. `=?utf-8?B?==E9?=`); the value is returned as is and a warning is logged.
- Fix malformed MIME structures aborting the parse (found by fuzzing the MIME structure, all present in v4.6.0):
  - a parameter `name*` without a value or with a NUL in its RFC 2231 charset in `Content-Type` or `Content-Disposition` (`IndexError`, `ValueError` in the stdlib parameter parser, also while the stdlib parses the message); the raw value of such a header field is used now, and a file name which cannot be decoded is treated as missing;
  - 8-bit text in a part with a charset the stdlib cannot decode with an error handler (e.g. `idna`, `UnicodeError`), in multipart parts without a usable boundary and in text attachments; it is decoded as ASCII now, as the stdlib does for unknown charsets;
  - a multipart part without a usable boundary whose other `Content-Type` parameters contain a line separator (e.g. `\x1d`), which the stdlib refuses to store again (`ValueError`); the repaired part keeps only the boundary;
  - an attached `message/rfc822` message which the stdlib cannot serialize with the default policy, e.g. a header field its address parser fails on (`AttributeError`) or one whose refolded value contains a line break, which Python 3.11.10, 3.12.5 and later refuse to write (`HeaderWriteError`, e.g. a form feed in `Content-Type` on Python 3.11); it is written with the compat32 policy then, which writes the header fields as they are, without that check;
  - text decoded to lone surrogates (e.g. UTF-7 `+2AA-`, `UnicodeEncodeError`): `decode.decode_body()` replaces them with a space, like undecodable bytes.
- Fix a single malformed header field aborting the parse. In the headers of a text part or an attachment, address fields the stdlib parser fails on (e.g. `Cc: "` or `To: x:"`, `IndexError`) or 8-bit values (`AttributeError`) made `decode_email_bytes()` raise; these header fields are read with the compat32 policy now, as the text parts already did for some errors.
- Fix the address extraction for values the stdlib address parser fails on (bug 27257) raising `TypeError` for `From`, `To` or `Cc` fields with 8-bit bytes, which aborted the parse: compat32 returns these values as `email.header.Header` objects, they are decoded before the addresses are extracted.
- Fix addresses being lost or made up for address fields the stdlib parses without an error but incompletely, with results depending on the Python patch version: an unterminated quote takes the rest of the value (`From: "John <a@b.example>` gave the sender `john <a@b.example>`, `From: "` gives `<>` on Python 3.13.18), and the text after an address was dropped (`To: a@b.example x <c@d.example>` gave only `a@b.example`). Recent Python versions also no longer raise on values the workarounds for bug 27257 were made for (`To: y:?;\xff <c@d.example>` gave `?` instead of `c@d.example` on Python 3.13.18). Address fields with such parse defects (`end of header inside quoted string`, `invalid address in address-list`) are handled like the values the stdlib fails on now, on every Python version: the addresses are extracted by regex and the raw value is kept. None of the 6 000 address fields of 2 700 sample mails has these defects.
- Fix `header.header` holding `email.header.Header` objects instead of strings for header fields with 8-bit bytes the default policy fails on (e.g. `Sender: \xff:?]`), which made `export_to_json()` raise `TypeError`.
- Fix `include_raw_body=True` not adding the text parts to the result (since v0.9, 2016): `parse_email()` stored them and then overwrote them. The result has the top level `raw_body` key of v0.5 again, a list of `(content transfer encoding, decoded text)` pairs, one per text part.
### Changes
- Split `parser.py` into modules with one task each: `policy` (the header parsing policy `CustomPolicy` and the header parsing limits), `headers` (header fields, addresses and authentication results, with the workarounds for values the stdlib fails on), `mime` (finding the start of a message, repairing and walking the MIME parts, the text parts), `attachments` (attachment entries: content, hashes, file type, anomalies), `hosts` (validation of domains and IP addresses, host names as browsers resolve them, the IP whitelist) and `indicators` (URLs, remote file shares, addresses, domains and IP addresses in text). `EmlParser` keeps the settings and builds the result from the parsed message (`self.msg`). The functions with many branches (`routing.parserouting()`, the indicator search, the received lines, the result) are split into steps. The parse result is unchanged apart from the fixes above, verified on a corpus of 3 200 e-mails and on fuzzed messages.
- The API of `EmlParser` is `__init__()` (all parameters as before), `decode_email()`, `decode_email_bytes()` and the result; `eml_parser.parser.CustomPolicy` and `eml_parser.parser.PartData` stay importable. The other methods were internal and are not available on `EmlParser` any more (`parse_email()`, `get_uri_ondata()`, `clean_found_uri()`, `headeremail2list()`, `get_valid_domain_or_ip()`, `get_file_hash()`, `get_hash()`, `get_mime_type()`, `string_sliding_window_loop()`, `parse_authentication_results()`, `repair_multipart()`, `limit_header_parsing()`, ...); their code is in the modules above. `decode.workaround_bug_27257()`, `decode.workaround_field_value_parsing_errors()` and `decode.compat32_policy()` moved to `headers` (`regex_addresses()`, `compat32_values()`, `using_policy()`).
- Walk the MIME parts iteratively in one place (`mime.iter_parts()`), for the text parts and the attachments. Nesting beyond `EmlParser.MULTIPART_RECURSION_LIMIT` still raises `RecursionError`.
- Use only public interfaces of the stdlib `email` package, except `Message._headers` in `policy.limit_header_parsing()` (the stdlib has no way to replace a header value in place, and deleting and adding the fields again is quadratic). The raw header values are read with a policy instead of `Message.raw_items()` (documented as internal), and attached messages are no longer written with a generator subclass using private attributes.
- Restore the policy of a message when parsing a header field with the compat32 policy fails as well; it was left on compat32.
- Build `regexes.url_regex_www` and the IPv6 pattern from shared fragments (same matches), and remove the unused `regexes.escape_special_regex_chars`.
- Add `decode.DEFAULT_DATE`.
- Type the result of `decode_email()` / `decode_email_bytes()`, the `pconf` parameter and the argument of `decode.export_to_json()` as `dict[str, Any]` instead of a bare `dict` (mypy strict); add the `types-regex` stubs to the `dev` dependencies.
### Tests
- Group the tests in one file per module (`test_parser.py` for the results of `EmlParser`), 100% line coverage of the package.
- Add tests for the new helpers and for the fixed behaviour.

## [v4.6.0]
### Fixes
- Fix domains and e-mail addresses next to non-ASCII letters being reported as fragments (since v4.4.0; vulnerability report by @4ktLuffy, thanks): `exämple.de` gave `mple.de`, `user@exämple.de` gave `user@ex` and `jörg@example.com` gave `rg@example.com`. Such a token is no longer reported in part. CJK, Thai and Korean text around a domain still ends it.
- Fix links with a non-ASCII host giving no domain, which let lookalike domains evade domain based matching (same report by @4ktLuffy): the host is converted like browsers do (`EmlParser.get_ascii_host()`, UTS #46), so `http://exämple.de/` gives `xn--exmple-cua.de` and invisible characters such as a zero width space are dropped. Hosts browsers reject give no domain.
- Fix URLs whose host uses an ideographic or full width full stop (`http://example。com/`) being dropped (found while analysing the same report).
- Fix `received_domain` reporting partial IP addresses, local parts of addresses and names cut at an underscore, and missing names with a single character label: `regexes.recv_dom_regex` now uses the host grammar of `routing` (found while analysing the same report).
### Changes
- Add the dependency `idna`.
### Tests
- Run tables of cases in one test each (`tests/table.assert_all_cases()`), reporting every failing case at once.
- Add tests for domains and addresses next to non-ASCII characters, for the conversion of URL hosts and for `received_domain`, and scaling tests for the changed patterns.
- Close the detector cached by file-magic at the end of the test session, which avoids an "Exception ignored in: MagicDetect.__del__" message at exit.

## [v4.5.0]
### Features
- Add the `part_hook` callback to `EmlParser`: when set, it is invoked for every part of the e-mail (text parts and attachments) at the point where its hash is computed, receiving a `PartData` with the part's content. The bytes handed to the hook are exactly the bytes that were hashed, and `PartData.sha256` matches the hash stored in the parse result (`body[].hash` or `attachment[].hash['sha256']`), so a consumer can inspect the part without the plaintext ending up in the returned structure. The hook is independent of `include_raw_body` and `include_attachment_data`, text attachments are delivered once per representation (as `body` and as `attachment`), and exceptions raised by the hook are not caught.

## [v4.4.0]
### Fixes
- Fix `regexes.dom_regex` missing domains in the body (#93, reported by 4ktLuffy): a domain followed by a port (`http://evil.example.com:8080/x`), a trailing dot (`Please visit evil.example.com.`), a comma, semicolon, colon, exclamation mark, double quote, bracket or non-ASCII text, or with a single character label (`www.a.example.com`) was not reported. The pattern was a list of the characters allowed around a domain; like `regexes.ipv4_regex` it now defines the ASCII characters which must not touch a domain, so any other character ends it, including an HTML entity such as `&nbsp;`. An encoded dot (`other.example&#46;com`) does not end a domain, and the local part of an address (`john.doe@`) is not one.
- Fix IP addresses being reported as domains in the body when every part had at least two digits (`192.168.189.66`, but not `1.2.3.4`), and version numbers and sizes (`8.9.1a`, `10.0pt`) being reported as domains. The last label of a domain consists of letters only or is punycode (`xn--p1ai`) now, like in `routing`.
- Fix `regexes.dom_regex` being quadratic in the length of a token of short labels (480 KB of `ab.ab.` took 5 s, 320 KB of `a-a.a-a.` 2.5 s). The labels are matched possessively and the last label is checked afterwards, which makes the search linear (25 ms). The body is searched in slices of at most about 8 KiB, which limited the impact to a constant factor.
### Changes
- The domains of URLs are also taken from the percent-decoded URL, so the target of a redirector (`https://safelinks.example/?url=https%3A%2F%2Fevil.example.com%2F`) is reported.
### Tests
- Add tests for the boundaries of domains, and scaling tests for `regexes.dom_regex` on long tokens (`REGEX_SHAPES` in `tests/test_performance_scaling.py`), which measure the patterns on their own as the slicing of the body hides super-linear patterns when parsing a message.

## [v4.3.0]
### Fixes
- Fix the collection of all header fields being quadratic in the number of fields (MSL-2026-030, reported by YUN GU (DrNbnonono)): `Message.get_all()` was called once per header name and scans every field each time, so a compliant 1 MiB message of 21 000 small fields took 44 s to parse, against 11 ms for the same 1 MiB in one field. The fields are grouped by name in one pass now (21 000 fields: 1.2 s). The output is unchanged.
### Changes
- Limit the structured parsing of header fields per message as defence in depth: structured parsing costs up to about 0.6 ms per address or `Received` field, so a message of many small fields kept a worker busy in proportion to its size even with linear parsing. At most `constants.MAX_PARSED_HEADER_FIELDS` (10 000) fields and `constants.MAX_PARSED_HEADER_BYTES` (2 MiB) of values, counted over the message and all its MIME parts, are parsed. The values beyond are kept raw in the output, like values longer than `constants.MAX_PARSED_HEADER_SIZE`, and the message reports a `HeaderParsingLimitDefect` in `header.defect`. The first occurrence of the sender, recipient, subject, date, message id and `Content-*` fields of the message and of each part (`constants.ALWAYS_PARSED_HEADERS`) is always parsed, so junk fields in front of them cannot hide them. Real messages have a few dozen to a few hundred fields; 40 000 `Cc` fields took 30 s and take 7.7 s now.
### Tests
- Add performance scaling tests (`tests/test_performance_scaling.py`) which fail if the parsing cost grows faster than linearly with the number of header fields, body indicators, MIME parts, attachments or nesting levels, by counting function calls (deterministic) and measuring CPU time. They are marked `slow` and only run with `pytest --run-slow` (option added in `tests/conftest.py`).

## [v4.2.1]
### Fixes
- Fix `regexes.email_regex_rfc2047` having a super-linear run time: a header value consisting of `=?` repeated 20 KB took 77 s to scan, which allowed a crafted header to stall the parser. The pattern is linear now. It also no longer accepts `|` as the encoding of an encoded word (`[B|Q|b|q]`).
- Fix the order of `received_email`, `received_domain`, `received_ip` and `received_foremail` being random between runs (depending on `PYTHONHASHSEED`) as they were built from a `set`, and the same for the addresses returned by `decode.workaround_bug_27257()`. They are returned in order of first appearance now.
- Fix the header cache in `CustomPolicy` suppressing log warnings: the warnings about an unfixable `Message-ID` or an unparseable `Date` were emitted inside the cached method, so they were only logged once per unique header value and silent for every later message. The warnings are logged on every access now, and the `Date` warning reports the parse error instead of a traceback.
### Changes
- Cache the result of the header parsing in `CustomPolicy`: the `email` module parses a header again on every access (`get()`, `get_all()`, `items()`), and about two thirds of all parses were repeats. The cache is bounded to 1024 entries.
- Only run the IPv6 pattern (`regexes.findall_ipv6()`) on text containing `::` or at least six colons, as no address can exist without. Together with the header cache, parsing is about twice as fast (800 mails, 6.7 s against 3.1 s, same output).
- Remove code that did nothing or was needlessly long: the `re` fallback in `regexes` (the `regex` module is a hard dependency), the `re.MULTILINE` flag of patterns without anchors, the redundant lookups of the `Date` header, ordered sets built with `Counter` and loops that only fill a list (the hashes of the IOCs, the lists of attachments and bodies). The output is unchanged.

## [v4.2.0]
### Fixes
- Fix `decode.robust_string2date()` replacing the UTC offset of dates parsed by dateutil with UTC: dateutil returns an offset without a name (`tzname()` is `None`) and every such date was treated as a date without time zone, so `Mon, 5 Oct 2026 09:12:44.123 +0200` (fractional seconds, which the `email` module does not parse) was reported two hours off. Only dates without an offset are set to UTC now.
- Fix `routing.parserouting()` mistaking host names ending in a keyword for `by`, `for`, `with` or `from` (`from toby (toby.example.com [192.0.2.1]) by mx.example.org` lost the `from` section, and the IP of the sending host was reported as `by`) and keywords inside comments (`(Postfix, from userid 1000)`, `(using TLS by default)`) starting a section. The keywords are found in one pass over the line, as whole words outside of parentheses.
- Fix `routing.parserouting()` and `routing.get_domain_ip()` reporting version numbers (`Exim 4.96`, `v82.22`, `8.12.0.beta16/8.12.0`), message ids (`86256895.00832fb3`, `1.b9.b1afe75`), the domains of addresses in angle brackets (`(envelope-from <s@sender.example>)`) and the local part of addresses (`user.name@host`) as hosts. The last label of a host name must consist of letters (or be punycode), and a host name is no longer lost when it is followed by a comma or a comment (`by mx.example(Lotus SMTP)`), is in square brackets, contains an underscore (`mail_gw1.example.com`, used by Exchange and Lotus servers) or has a single character label (`mail10.m.example.net`). A received line wrapped in `[...]` is parsed.
- Fix `routing.parserouting()` and `routing.cleanline()` being quadratic for runs of semicolons or white space (a line with 40 000 semicolons took six seconds).
- Fix `routing.parserouting()` not reporting the `date` of lines with fractional seconds (`07:24:22.501 +0000`), AM/PM, a comment with an unclosed parenthesis in front of it, a line wrapped in `[...]` or other characters the old date pattern did not know (and no longer accepting garbage such as `-04= 00` that dateutil turned into a wrong date), and reporting empty strings for empty `from`, `by`, `with` and `for` sections (they are omitted now). Lines without any relay but with a date (`(qmail 4711 invoked by uid 500); 28 Sep 2002 16:21:17 -0000`) keep the `Nothing Parsable` warning and now also have their `date`.
- The lists of `routing.get_domain_ip()` and of `for` are in order of first appearance and no longer depend on `PYTHONHASHSEED`.
### Changes
- Rewrite `routing.parserouting()`: instead of several passes over the line (lower case, space normalisation, comment removal, date pattern, dynamic pattern per line) it finds the structure in one pass with one regular expression and takes the sections from the original line. It is about twice as fast (about 35 µs against 58 µs per line on real received lines). Removed the unused `regexes.cleanline_regex` and `regexes.date_regex`.

## [v4.1.0]
### Fixes
- Fix `decode.decode_string()` returning the literal string `'None'` whenever `charset_normalizer` could not detect an encoding (`str(None)`). This made the intended fallback unreachable and silently discarded the content, including any IOCs in it. The fallback is now UTF-8 followed by latin-1, which cannot fail and therefore always preserves the ASCII parts of the input.
- Fix the `ignore_bad_start` option, which could never work as intended: the check for a header in the first line compared bytes to a list and was always true, and the rebuilt data had all line feeds removed, so for LF-only files the headers and the body were merged into one line (and the body hash of valid messages changed). The garbage in front of the first header field is now skipped by slicing the original data, which also removes the documented performance penalty of this option.
- Fix `decode.export_to_json()` raising `TypeError` for results created with `include_attachment_data=True`, as `decode.json_serial()` could not serialize the `bytes` attachment data. It is now exported as (base64) text.
- Fix `decode.json_serial()` raising `OverflowError` for timezone aware dates close to `datetime.min`/`datetime.max` (e.g. `Date: Fri, 31 Dec 9999 23:59:59 -0500`) when converting them to UTC, which allowed a crafted `Date` header to break `export_to_json()`. Such dates are now exported with their original offset.
- Fix `decode.rfc2047_decode()` raising `LookupError` for RFC2047 encoded words with an unknown charset (e.g. `=?foo-bar?q?x?=`), which allowed a crafted header to abort the parsing of the whole message. The charset is now detected instead.
- Fix the order of the parsed headers (`header['header']`) being random between runs (depending on `PYTHONHASHSEED`) as it was built from a `set`. Headers are now returned in the order of their first occurrence in the message. Additionally, headers whose names only differ in case (e.g. `X-Foo` and `x-foo`) no longer have their values duplicated.
- Fix all attachments without a file name being named `part-000`. The counter used by `traverse_multipart()` was passed by value and thus never advanced between parts. It is now shared by the whole traversal, so unnamed attachments are numbered `part-000`, `part-001`, ... (every attachment consumes a number). As a consequence the `counter` argument of `traverse_multipart()` and `prepare_multipart_part_attachment()` is now an iterator instead of an `int`.
- Security: Stop using `uuid.uuid1()` for the internal body and attachment ids, as version 1 UUIDs embed the MAC address of the host and a timestamp and so leak information about the machine running the parser. Random version 4 UUIDs are used instead.
- `EmlParser` no longer rebinds `eml_parser.regexes.email_regex` at construction time; the e-mail regex is per-instance state passed to `CustomPolicy`, `parserouting()` and `workaround_bug_27257()`, so parsers with different `email_force_tld` settings can coexist (also across threads).
- Fix URLs without scheme (e.g. `www.example.com/path`) being completely missing from the result in the default (hashed) mode. They are now reported as `uri_noscheme_hash` (SHA-256 of the lower-cased value, like `uri_hash`). With `include_raw_body=True` they were already reported as `uri_noscheme`.
- Fix `decode.robust_string2date()` filling in the missing parts of incomplete dates (e.g. `March 2024`, `Tue, 5 Mar` or `12:30`) from the current date, which made the result depend on the day of the analysis. Missing parts are now taken from `1970-01-01`.
- Fix the reported `defect` list consisting of empty strings (`str()` of most stdlib defects is empty). The name of the defect class, e.g. `NoBoundaryInMultipartDefect`, is reported now, followed by the message if there is one.
- Fix body text (and header fragments) being decoded with `errors='ignore'`, which dropped undecodable bytes and glued the neighbouring characters together, creating indicators which are not in the message (`http://good\xff.evil.com` became `http://good.evil.com`). Undecodable bytes in the body are now replaced with a space, so they separate indicators instead of joining them or becoming part of them. An unknown charset falls back to charset detection instead of dropping all non-ASCII characters (new `decode.decode_body()`).
- Fix the URL lists of the body being non-deterministic or full of duplicates: `uri` and `uri_noscheme` were built from a `set` (order depending on `PYTHONHASHSEED`, which also made the derived `domain` and `ip` lists random) and `uri_hash` held one entry per occurrence of a URL. All are now unique and in order of first appearance.
- Fix `string_sliding_window_loop()` cutting tokens in half and losing parts of large bodies (the rewind logic could move the end of a slice behind its start, so text was skipped and URLs, domains and addresses at slice borders were missed or truncated). Slices now end at the next whitespace and cover the body completely. The unused look-around heuristics are removed, which also makes parsing of large bodies faster.
- Detect the encoding of a body if decoding it with the declared charset loses bytes (declared charsets are often wrong, e.g. `us-ascii` for UTF-8 text), so non-ASCII indicators are not replaced by U+FFFD. Bodies larger than `decode.MAX_CHARSET_DETECTION_SIZE` are exempt to keep parsing fast.
- Fix false positive indicators: IPv4 and IPv6 addresses are no longer extracted from inside longer dotted numbers, words or host names (`1.2.3.4.5`, `v1.2.3.4`, `1.2.3.4.nip.io`, `std::vector`, `1:2:3:4:5:6:7:8:9`), names with a numeric top level domain (`999.1.1.1`, `v1.20.30`) are no longer accepted as hosts, and file names (`invoice.pdf`, see the new `eml_parser.constants.FILE_EXTENSIONS`) are not reported as domains, unless the extension is a top level domain according to the public suffix list (e.g. `evil.zip`).
- Fix multipart messages with a missing, wrong or not found boundary yielding no body and no attachment at all, hiding all URLs, e-mail addresses and attachments in them. Such parts are now split using the first line looking like a delimiter, nested ones too, and a part without any delimiter is scanned as text (`EmlParser.repair_multipart()`). The defects are still reported.
- Fix indicators in attachments which carry links being missed: only inline text and `.htm`/`.html` attachments were scanned like the text of the e-mail. Now attachments with a content type (`image/svg+xml`, `application/javascript`, ...) or extension (`.txt`, `.url`, `.svg`, `.js`, `.vbs`, `.ps1`, `.hta`, `.bat`, `.ics`, `.eml`, ...; see `eml_parser.constants`) of scripts, shortcuts, web pages, SVG and invitations are scanned, up to `MAX_TEXT_ATTACHMENT_SIZE` (10 MiB). Data attachments (XML, JSON, CSV, logs) are not scanned as they mostly consist of namespace and schema URLs. Scanned attachments also remain in the attachment list.
- Fix XML namespace declarations (`xmlns="http://www.w3.org/TR/REC-html40"`, as in every Outlook HTML mail or SVG) being reported as URLs and domains. They are skipped when scanning bodies; the raw body is unchanged.
- Fix file names in the path of a URL (`http://host/dl/payload.docx`) being reported as domains.
- Fix `parse_email()` raising `UnicodeEncodeError` for `message/rfc822` attachments whose text the generator cannot encode (the size of the attachment is now calculated from a lossy rendering instead).
- Fix the multipart repair (`EmlParser.repair_multipart()`) looping forever if the stdlib decodes the guessed boundary (e.g. an encoded word like `=?x?q?=ff?=b`), and raising `RecursionError` for thousands of nested multiparts. Such parts are now scanned as text.
- Fix `parse_authentication_results()` being quadratic for a header with deeply nested comments (it now uses `decode.noparenthesis()`, which works in one pass).
- Fix hostile headers raising `TypeError` (RFC 2047 words in the relaxed header parsing path) or `ValueError` (address parts with CR/LF) in `parse_email()` and `headeremail2list()`, and `decode.robust_string2date()` raising `decimal.InvalidOperation` for absurd numbers in a date.
- Fix headers with huge values taking minutes to parse: the structured header parsers of the stdlib are quadratic in the length of a value (a Content-Type with 400 KB of parameters took a minute). Values longer than `constants.MAX_PARSED_HEADER_SIZE` (8 KiB) are not run through them; addresses are still extracted, other values are kept as text and an overlong `Date` is the default date.
- Fix the scan for URLs in HTML attributes (with `include_href`) being quadratic on bodies with a long tag opening without `>` (1.4 MB of `<form ` took 87 s): the old pattern restarted a lazy scan at every `<tag` position. The scan is now two-stage and linear: it locates the attribute values (`regexes.url_regex_href_attr`) and verifies that the nearest tag opening (up to `regexes.URL_HREF_TAG_WINDOW` characters) carries the attribute (`regexes.findall_href()`). Three minor behaviour differences vs. the old pattern are documented in `eml_parser.regexes.py`.
### Changes
- Move `routing.noparenthesis()` to `decode.noparenthesis()`, as it is no longer specific to the received lines, and add the optional `replacement` argument (inserted in place of every removed pair).
- Cache the validation of host names and IP addresses per `EmlParser` instance (bounded LRU), as bodies contain the same hosts over and over. `domain_force_tld` and `ip_force_routable` must therefore not be changed after construction.
### Added
- Report URLs whose host is an IPv4 address in an obfuscated notation (`http://3232235777/`, `http://0xC0A80101/`, `http://0xC0.0xA8.1.1/`, `http://127.1/`), which browsers resolve like normal addresses and which are a common phishing/filter evasion trick; their address is added to the observed IPs (honouring `ip_force_routable` and `whiteip`). New `EmlParser.get_obfuscated_ip()`, based on `socket.inet_aton()`.
- Extract URLs from more HTML attributes: `form action`, `button`/`input` `formaction`, `iframe`/`frame`/`script`/`embed`/`source`/`audio`/`video`/`track`/`input` `src`, `area`/`link`/`base` `href`, `object data`, `body background`, `xlink:href`. These are the usual targets of phishing forms, hidden frames, remote scripts and redirects. Attribute values are normalised like a browser does before use (`decode.normalize_attribute_url()`: character references, tabs and line breaks inside the scheme, backslashes), protocol-relative URLs (`//host/path`) are reported and relative references (`images/logo.png`, `page.html`) are no longer mistaken for hosts.
- Add `anomaly` to attachments which disguise their type: `filename-bidi-control` (right-to-left override U+202E and friends), `filename-control-chars`, `filename-double-extension` (`invoice.pdf.exe`), `filename-trailing-dot-or-space`, `filename-padding` (a run of spaces hiding the real extension) and `extension-content-mismatch` (a PE/ELF executable named like a document or picture or without extension). New module `eml_parser.anomalies`.
- Add `header.authentication` with the SPF, DKIM, DMARC (and ARC, iprev, ...) results found in the `Authentication-Results` and `Received-SPF` headers, e.g. `{"spf": ["pass"], "dkim": ["fail"]}`. These headers can be forged by the sender and are only meaningful if added by a server you trust.
- Detect remote file shares in bodies and text attachments: UNC paths (`\\host\share\file`, the WebDAV forms `\\host@SSL\DavWWWRoot\x` and `\\host@8080\x`, `\\?\UNC\host\share`) and `file://host/share`, `file:////host/share` and `smb://host/share` URLs. Opening such a path makes the client contact and authenticate to the host (NTLM hash leak) or fetch content from it. They are reported as `unc` (`unc_hash` without `include_raw_body`) and their host is added to the observed domains and IPs (numeric hosts and encoded IPv6 `*.ipv6-literal.net` are resolved; bare NetBIOS names, `localhost`, escaped text such as `C:\\Users\\Bob` and local `file:///C:/` URLs are ignored).
- Create `EmlParser` objects much faster (about 0.1 ms instead of about 40 ms): the public suffix list is parsed once per setting of `domain_force_tld` and shared by all parsers instead of once per parser. This matters most when a new parser is created for every message and makes the test suite about three times faster.

## [v4.0.0]
### Breaking
- Set minimum supported Python version to 3.11.
- Upgrade typing syntax for Python 3.11.
### Changes
- Security & Performance: Make the regex package a core dependency instead of an optional extra, as its engine evaluates the address/URL patterns in linear time even on pathological input (no catastrophic backtracking), which removes the remaining ReDoS primitive of the stdlib re fallback regardless of header length, and additionally speeds up parsing of large or malformed files.

## [v3.0.5]
### Fixes
- Security & Performance: Fix $O(n^2)$ algorithmic complexity DoS in body URL/domain extraction by re-extracting domains once from the deduplicated URL set after slicing, instead of re-scanning the entire accumulated URL list on every sliding-window slice (thanks @manus-pi - GHSA-mx3x-26cx-vw34).
- Fix the e-mail address parsing regex by limiting the local-part length, mitigating an issue with quadratic complexity when searching for e-mail addresses in very long strings (thanks Arpit Jain / @arpitjain099).

## [v3.0.4]
### Fixes
- Security & Performance: Fix $O(n^4)$ algorithmic complexity DoS in routing.parserouting by replacing static npdate regex matching with non-greedy sequence terminators (thanks @iam-niranjan).

## [v3.0.3]
### Fixes
- Fix `AttributeError` crash in `rfc2047_decode()` when decoding header values that contain no RFC2047 encoded-word (e.g. plain ASCII). `email.header.decode_header()` returns `str` fragments in that case instead of `bytes`, which was previously assumed unconditionally.
- Fix `email_no_force_tld_regex`/`email_force_tld_regex` incorrectly matching a comma (`,`) as part of an e-mail local-part due to an unescaped hyphen forming an unintended character range (`+` to `/`) in the regex character class. This could cause two comma-separated addresses to be merged into a single, invalid match.
- Fix a potential crash in `headeremail2list()` when a header contains an unquoted display name ending in a bare period (e.g. `Test.<test@example.com>`). The stdlib's `email.headerregistry` parser can itself raise on this input, and the exact exception type it raises for this case has varied across Python versions; this exception is now caught and we fall back to regex-based e-mail extraction instead of propagating the error.
- Fix PLW2901 issues

## [v3.0.2]
### Changes
- Reduce the time complexity of receive line parsing from quadratic to linear
- Properly handle HTML entities in extracted URLs
- Catch the *RecursionError* that can occur when parsing certain headers involving e-mail addresses,
  and fall back to regex-based parsing

## [v3.0.1]
### Changes
- Address unlimited recursion issue by raising *RecursionError* if *MULTIPART_RECURSION_LIMIT* has been reached (defaults to 100).

## [v3.0.0]
### Breaking
- Set minimum supported Python version to 3.10 with 3.9 being EoL.
- Upgrade typing syntax for Python 3.10

## [v2.0.1]
### Fixes
- Fix path traversal vulnerability in the example code "examples/recursively_extract_attachments.py" (#88, thanks @redyank)

## [v2.0.0]
### Breaking
- Set minimum supported Python version to 3.9
- Remove pyre2 as it hasn't been updated in a long time and regex seems to be the better lib here
- Remove long deprecated methods "decode_email", "decode_email_b"

### Changes
- Add ruff config
- Add Python 3.12 to tests

## [v1.17.5]
### Changes
- Remove obsolete methods.
- Rework hashing wrapper methods.

### Added
- Add a custom e-mail parsing policy for fixhing invalid values as soon as possible.
  - Currently implemented for invalid message-id and date parsing.

## [v1.17.4]
### Changes
- Renamed eml_parser.eml_parser to eml_parser.parser to make imports safer. This should not break any usage but nonetheless
  make sure to verify that you are not importing eml_parser.eml_parser.
- While adding tests for Python 3.11, cchardet fails to install. Turns out it seems to be abandoned and as such it has been
  replaced with [charset-normalizer](https://github.com/Ousret/charset_normalizer).
- Migrate setup.cfg to pyproject.toml

### Fixes
- Fix typing and linter issues.

## [v1.17.3]
### Fixes
- Fix parsing bad message-id formats #79.

## [v1.17.2]
### Fixes
- When serialising RFC822 payloads, use a custom policy which has no limits on line-lenthgs as this breaks badly encoded messages.

## [v1.17.1]
### Fixes
- Fix issue #76 "If a CR or LF is found in a malformed email address header fields (From/To/etc.), the ValueError breaks the parsing." (@malvidin, @cccs-rs)

## [v1.17.0]
### Added
- Add Public Suffix List validation options for URLs and email addresses. (@malvidin)
- Add ip_force_routable option to filter out non-routable IPs. (@malvidin)
- Add domain_force_tld option to filter out domains with invalid TLDs. (@malvidin)
- Add include_www option to include potential URLs without a scheme. (@malvidin)
- Add IP, domain, and Public Suffix List filtering tests. (@malvidin)
- Add www_regex and dom_regex tests. (@malvidin)
- Add optional matching for HTML SRC and HREF. (@malvidin)

### Changes
- Moved URL parsing options to EmlParser from get_uri_ondata. (@malvidin)

### Fixes
- Ensure string_sliding_window_loop includes the last slice of the body. (@malvidin)
- Keep subsequent URLs if URLs are comma separated. (@malvidin)
- Fix linter warnings.
- Add typing dev dependencies.

## [v1.16.0]
### Fixes
- Fix catastrophic backtracking on url regex, add related tests for backtracking, unicode, and IPv6. (thanks @malvidin)
- Add Unicode character ranges for re2. (thanks @malvidin)
- Add tests for url_regex_simple, change where parens are matched in url_regex_simple, specify which re engine needs which expression. (thanks @malvidin)
- Match URLs with trailing ? with url_regex_simple. (thanks @malvidin)

## [v1.15.0]
### Added
- As has been reported in #62 and #63 there can be issues with certain regular expressions (in this case URL regex) where the regex engine just runs forever (commonly referred to "catastrophic backtracking").
In order to make testing two seemingly popular (and with good cross-platform wheel support) alternative regex engines easier, two *extra* flags have been introduced:
  - **regex** - for testing the [regex](https://pypi.org/project/regex/) library
  - **pyre2** - for testing the [pyre2](https://pypi.org/project/pyre2/) library

  **Note-1:** These are temporary extra tags which may be removed in future releases.

  **Note-2:** eml_parser will transparently use regex if it is found, or pyre2 (in that order).

### Changes
- *eml_parser.regex* has been renamed to *eml_parser.regexes* in order not to clash with the *regex* python module.

## [v1.14.8]
### Changes
- Converted the documentation to mkdocs.

### Fixed
- Fixed a bug in FROM header field parsing. In case the *display name* part contained an e-mail address, that one was naively used instead of properly parsing the field.

## [v1.14.7]
### Changes
- Cleanup example scripts.

### Fixed
- Handle extra case of when chardet detects VISCII text which Python is currently unable to decode (thanks @cccs-rs #59).

### Added
- Add multipart boundary marker as discussed in #56, in order to easier distinguish parts.

## [v1.14.6]
### Fixed
- Fixed a major bug which resulted in not all URLs being returned because of a variable which was overwritten instead of being extended.
- Handle URL parsing issue and only emit a warning with the problematic URL but do not break the rest of the parsing.
- Filter out any scheme-only URLs.
- Make sure the URL parsing regex only matches URLs with scheme (as it is supposed to).

### Changes
- Try to detect partial URLs (looking for a scheme) and extend the sliced body window accordingly. This allows for better URL extraction.


## [v1.14.5]
### Fixed
- Prevent routing.parserouting() from throwing an exception on unparsable receive lines (thanks @kinoute #54).

### Changes
- Do not unnecessarily call *eml_parser.decode.robust_string2date* on an empty string.

## [v1.14.4]
### Fixed
- Fix routing.parserouting() to handle domains containing the word 'from' by themselves (thanks @jgru #51).

## [v1.14.3]
### Changed
Adapted the *examples/simple_test.py* to use the eml_parser class instead of the deprecated method.

### Fixed
- When parsing URLs from the body:
    - do not try to replace "hxxp" by "http" as we do not parse "hxxp" anyway (legacy)
    - skip URLs with no "."
    - update the regex for searching for URLs based on https://gist.github.com/gruber/8891611 in order to prevent infinite runs in certain cases (thanks @kevin-dunas)

## [v1.14.2]
### Fixed
Implemented a workaround for an upstream bug (https://bugs.python.org/issue30681) which breaks EML parsing if the source EML contains an unparsable date-time field (thanks @nth-attempt).

## [v1.14.1]
### Fixed
Fixed a bug which prevented correct attachment parsing in certain situations (thanks @ninoseki).

## [v1.14.0]
### Changed
Use simple less time consuming regular expression for searching for IPv4 addresses, in turn use *ipaddress* for both IPv4 and IPv6 address validation which is fast and gives in turn leads to more correct matches.

## [v1.13.0]
### Added
- Simplify the code by using a sliding window body slicing method

### Changed
- Use alternative URL extraction regular-expression
- Fix other regular-expressions (non-required escaping and ^)
  - No longer support parsing h**xx**p(s) style URLs

### Fixed
- In some cases the extracted features (i.e. domain, IP, URL, e-mail) were not correct due to wrongfully cutting through the body. This has been fixed by extending the text slice to a character unrelated to the match pattern.

## [v1.12.0]
### Added
- Added **EmlParser** class in order to simplify inner workings.
- Moved typing annotations inline.

### Changed
- Replaced a couple of regular expression used by simpler string operations for improved parsing speed.
- Renamed (internal) method *give_dom_ip* to *give_dom_ip*.
- Simplify mime-type detection

### Deprecated
- Deprecated Python support for versions <3.7.
- Deprecated the usage of *eml_parser.decode_email* and *eml_parser.decode_email_b*. You should use the class instead.

### Fixed
- Fixed docstrings.
- Removed any broad *Exception* usage.
- Fixed import orders.
- Extra requires option *file-magic* was renamed to *filemagic* -> pip does not seem to work with "-" in the name.
