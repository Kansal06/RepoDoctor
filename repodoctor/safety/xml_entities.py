"""XML bombs. Entity sizes are calculated from the declarations, general entities are never expanded.

Expat reads the declarations and stops where the DOCTYPE ends. It does expand internal parameter
entities on the way, and stops by itself at 8 MB and 100 times the input. External files are never
opened: a reference to one is read as an empty file, so the declarations after it are still seen.
"""

from __future__ import annotations

import re
from collections import Counter
from posixpath import dirname, join, normpath
from urllib.parse import unquote, urlsplit
from xml.parsers import expat

from .. import limits
from . import SUSPICIOUS, THREAT, Blob, Budget, Log, Visit

EXTENSIONS = frozenset(
    "atom axml config csproj dbk ditamap docbook fsproj fxml gml gpx jelly jrxml kml nuspec plist pom props "
    "rdf resx rng rss storyboard svg targets tei tld vbproj vcxproj wsdl xaml xhtml xib xlf xliff xmi xml "
    "xsd xsl xslt xul".split()
)
DTD_EXTENSIONS = frozenset(("dtd", "ent"))
# These hosts publish the entity files that XHTML, DocBook and RFC sources normally refer to.
STANDARD_HOSTS = ("w3.org", "docbook.org", "oasis-open.org", "resource.org", "ietf.org", "rfc-editor.org")

_START = re.compile(rb"[\xef\xbb\xbf\xff\xfe\0\s]*+(?=<)")
_DECLARES = re.compile(rb"<!(?:ENTITY|ATTLIST)|<\0!\0(?:E\0N\0T\0I\0T\0Y|A\0T\0T\0L\0I\0S\0T)")  # also UTF-16, in both byte orders
_UTF7 = re.compile(rb"""<\?xml[^>]{0,200}encoding\s{0,9}=\s{0,9}["'](?:unicode-1-1-)?utf-?7""", re.I)
_UTF32_OR_EBCDIC = (b"<\0\0\0", b"\0\0\0<", b"\xff\xfe\0\0", b"\0\0\xfe\xff", b"\x4c\x6f\xa7\x94")
# `<?xml` in the encodings that expat cannot read, for files whose name does not say XML
_UNREADABLE = tuple(bom + "<?xml".encode(codec) for codec in ("utf-32-le", "utf-32-be", "cp037")
                    for bom in (b"", "\ufeff".encode(codec) if codec != "cp037" else b""))
# Declarations that only SGML allows, as in the HTML 4 files. Every XML parser stops there.
_SGML = re.compile(rb"<!(?:ENTITY\s[^>]*?(?:\s[CS]DATA\s|\s--)|ELEMENT\s[^>]*?\s(?:[-O]\s+[-O]\s|--)|ATTLIST\s[^>]*?\s--)")
_TOKEN = re.compile(r"<!--|<!\[CDATA\[|<\?|&([^&;<\s#][^&;<\s]*+);|(<[^\s/>!?<&]++)")
_REMOTE = re.compile(r"\s*(?:(?:file|https?|ftps?|smb|gopher|ldaps?|php|phar|expect|jar|netdoc):|[\\/]|[a-z]:[\\/])", re.I)
_ENDS = {"<!--": "-->", "<![CDATA[": "]]>", "<?": "?>"}
_CAP = 1 << 60  # sizes stop growing here, so hostile input cannot make the numbers themselves huge
_FLOOR = 10 * limits.MB

_FIX = "Do not open this file with an XML parser that expands entities. Remove it if you do not need it."


class _Stop(Exception):
    pass


def inspect(blob: Blob, log: Log, budget: Budget, visit: Visit) -> None:
    data = blob.data
    start = _START.match(data)
    head = data[start.end():start.end() + 20].replace(b"\0", b"") if start else b""
    ext = blob.name.rpartition(".")[2]
    is_dtd = ext in DTD_EXTENSIONS or head.startswith((b"<!ENTITY", b"<!ELEMENT", b"<!ATTLIST"))
    is_xml = is_dtd or ext in EXTENSIONS or head.startswith(b"<?xml") or data.startswith(_UNREADABLE)
    if not is_xml and not start:
        return
    if is_xml and (data.startswith(_UTF32_OR_EBCDIC) or start and _UTF7.match(data, start.end())):
        log.gap("xml", "An XML file uses a text encoding that RepoDoctor cannot read.")
        return
    if not _DECLARES.search(data):
        if is_xml:
            log.checked["xml"] += 1  # without a declaration there is nothing that could expand
        return

    entities, defaults, addresses, body, error = _read(data, start.end() if start else 0, is_dtd)
    inner = (blob.member or blob.path).rpartition(" > ")[2]
    external = sum(_is_dangerous(address, inner) for address in addresses)
    sizes, circle = _sizes(entities, defaults)
    if circle or error == expat.errors.codes[expat.errors.XML_ERROR_RECURSIVE_ENTITY_REF]:
        log.hit("xml", SUSPICIOUS, "recursive-entity", "XML entities that refer to each other in a circle",
                "Entities in this XML file refer to each other in a circle. Parsers normally refuse a document "
                "that uses one of them.",
                "Correct the declarations. A test file for an XML parser can stay as it is.", blob)
    largest = max(sizes.values(), default=0)
    stopped = error == expat.errors.codes[expat.errors.XML_ERROR_AMPLIFICATION_LIMIT_BREACH]
    total = sum(defaults.values())
    if _is_bomb(largest * (len(body) // 3), data):
        total = max(total, min(_CAP, sum(n * sizes.get(name, 0) for name, n in _references(body).items())))
    if _is_bomb(total, data) and not is_dtd:
        log.hit("xml", THREAT, "entity-expansion", "XML entities that expand to a huge size",
                f"This {_size(len(data))} XML file expands to {'more than ' if total >= _CAP else ''}{_size(total)}.",
                _FIX, blob, expanded=total, stored=len(data))
    elif stopped and not is_dtd:
        log.hit("xml", THREAT, "entity-expansion", "XML entities that expand to a huge size",
                f"The declarations of this {_size(len(data))} XML file expand to more than 100 times its size. "
                "The parser stopped there.", _FIX, blob, stored=len(data))
    elif stopped or _is_bomb(largest, data) and (addresses or not _is_complete(body)):
        size = "more than 100 times its size" if stopped else ("more than " if largest >= _CAP else "") + _size(largest)
        log.hit("xml", SUSPICIOUS, "entity-expansion", "XML entities that expand to a huge size",
                f"This {_size(len(data))} file declares entities that can expand to {size}"
                + (" when a document uses them." if is_dtd else ". RepoDoctor cannot tell whether they are used."),
                _FIX, blob, strong=True, stored=len(data))
    if external:
        log.hit("xml", SUSPICIOUS, "external-entity", "XML entity that reads another file or address",
                f"This XML file declares {external} {'entity' if external == 1 else 'entities'} that would make a "
                "parser read a file on the computer or contact a network address.",
                "Check why the file needs this. Turn off external entities in the parser that reads it.",
                blob, strong=True, entities=external)
    if error is None:
        return
    if not error:
        log.checked["xml"] += 1
    elif is_xml:
        log.gap("xml", "The entity declarations of an XML file are badly formed and could not be read completely.")


class _Declarations:
    """What expat reports up to the first element."""

    def __init__(self, data: bytes, encoding: str | None, is_dtd: bool) -> None:
        self.data, self.encoding, self.is_dtd = data, encoding, is_dtd
        self.entities: dict[str, str] = {}
        self.attributes: dict[tuple[str, str], int] = {}
        self.addresses: list[str] = []
        self.error: int | None = 0
        self.at = 0
        self.declared_encoding: str | None = None
        self.unread = is_dtd
        self.parsers = [expat.ParserCreate(None if is_dtd else encoding)]

    def _declaration(self, _version, name, _standalone):
        self.declared_encoding = name

    def _declared(self, name, is_parameter, value, _base, system, _public, notation):
        if value is not None and not is_parameter:
            self.entities.setdefault(name, value)
        elif value is None and notation is None:
            self.addresses.append(system or "")

    def _attribute(self, element, name, _type, default, _required):
        self.attributes.setdefault((element, name), len(default or ""))

    def _skipped(self, *_):
        self.error = 11  # an unknown parameter entity: expat ignores the declarations after it

    def _stop(self, *_):
        self.at = self.parsers[0].CurrentByteIndex
        raise _Stop

    def _external_file(self, context, *_):
        content, self.unread = self.data if self.unread else b"", False
        if not content:
            self.addresses.append("")
        override = [self.encoding] if content and self.encoding else []
        self.parsers.append(self.parsers[-1].ExternalEntityParserCreate(context, *override))
        self.parsers[-1].Parse(content, True)
        self.parsers.pop()
        return 1

    def read(self) -> None:
        parser = self.parsers[0]
        parser.SetParamEntityParsing(expat.XML_PARAM_ENTITY_PARSING_ALWAYS)
        parser.XmlDeclHandler = self._declaration
        parser.EntityDeclHandler = self._declared
        parser.AttlistDeclHandler = self._attribute
        parser.SkippedEntityHandler = self._skipped
        parser.ExternalEntityRefHandler = self._external_file
        parser.EndDoctypeDeclHandler = parser.StartElementHandler = self._stop
        try:
            # With standalone, expat reads on after a parameter entity that another file would declare.
            parser.Parse(b'<?xml version="1.0" standalone="yes"?><!DOCTYPE a SYSTEM "a"><a/>' if self.is_dtd else self.data, True)
        except _Stop:
            pass
        except expat.ExpatError as e:
            self.error = e.code
            if e.code not in (18, 19) and self.is_dtd and _SGML.match(
                    self.data, max(0, self.data.rfind(b"<!", 0, self.parsers[-1].ErrorByteIndex + 1))):
                self.error = None
        except (LookupError, ValueError):  # from Python's codecs, for the declared encoding
            self.error = 18


def _read(data: bytes, start: int, is_dtd: bool) -> tuple[dict[str, str], dict[str, int], list[str], str, int | None]:
    """General entities with their text, the size of the default attributes of each element (as "<name"),
    the addresses of external entities (and an empty one for an external DTD), the text after the DOCTYPE, and expat's error code: 0 when the
    declarations were read completely, None when the file is SGML and not XML."""
    utf16 = b"\0" in data[:start + 4]
    if not utf16:
        data = data[start:]  # white space before the XML declaration is an error, but some parsers accept it
    # An encoding that expat does not know, or a wrongly declared one, is read again byte by byte.
    for encoding in (None, "ISO-8859-1"):
        doc = _Declarations(data, encoding, is_dtd)
        doc.read()
        if doc.error not in (18, 19):  # unknown or incorrect encoding
            break
    defaults: Counter[str] = Counter()
    for (element, _), size in doc.attributes.items():
        defaults["<" + element] += size
    codec = ("utf-16-be" if start % 2 else "utf-16-le") if utf16 else encoding or doc.declared_encoding or "utf-8"
    body = data[doc.at:].decode(codec, "replace") if doc.at and not is_dtd else ""
    return doc.entities, defaults, doc.addresses, body, doc.error


def _is_complete(body: str) -> bool:
    """Whether the text after the DOCTYPE is well formed. Its entities are not declared here, so none expands."""
    if "\ufffd" in body:  # some bytes could not be decoded, and an entity name may be among them
        return False
    try:
        expat.ParserCreate().Parse('<!DOCTYPE a SYSTEM "a"' + body, True)
    except (expat.ExpatError, ValueError):
        return False
    return True


def _is_dangerous(address: str, path: str) -> bool:
    if not _REMOTE.match(address):  # a relative address is normal while it stays in the repository
        return f"{normpath(join(dirname(path), unquote(address).strip().replace(chr(92), '/')))}/".startswith("../")
    try:
        host = urlsplit(address.strip()).hostname or ""
    except ValueError:
        return True
    standard = re.fullmatch(r"[a-z0-9.-]+", host) and f".{host}".endswith(tuple(f".{h}" for h in STANDARD_HOSTS))
    return not (standard and address.strip().lower().startswith("http"))


def _references(text: str) -> Counter[str]:
    """How often the text uses each entity, and each element (as "<name")."""
    found: Counter[str] = Counter()
    at = 0
    while match := _TOKEN.search(text, at):
        at = match.end()
        if name := match[1] or match[2]:
            found[name] += 1
        else:  # a comment, CDATA section or processing instruction: nothing in it is expanded
            end = text.find(_ENDS[match[0]], at)
            if end < 0:
                break
            at = end
    return found


def _sizes(entities: dict[str, str], defaults: dict[str, int]) -> tuple[dict[str, int], bool]:
    """The expanded size of every entity, and whether some of them form a circle. Without recursion."""
    sizes = dict(defaults)
    circle = False
    parts: dict[str, Counter[str]] = {}  # entities that are being worked on
    for first in entities:
        stack = [first]
        while stack:
            name = stack[-1]
            if name in sizes:
                stack.pop()
            elif name not in parts:
                parts[name] = Counter({k: n for k, n in _references(entities[name]).items() if k in entities or k in defaults})
                circle = circle or any(k in parts and k not in sizes for k in parts[name])
                stack += [k for k in parts[name] if k not in parts]
            else:
                own = len(entities[name]) - sum(n * (len(k) + 2) for k, n in parts[name].items() if k in entities)
                sizes[name] = min(_CAP, own + sum(n * sizes.get(k, 0) for k, n in parts[name].items()))
                stack.pop()
    return sizes, circle


def _is_bomb(size: int, data: bytes) -> bool:
    return size > limits.SAFETY_MAX_UNPACKED or size > _FLOOR and size > limits.SAFETY_BOMB_RATIO * len(data)


def _size(size: int) -> str:
    for unit in ("bytes", "KB", "MB", "GB"):
        if size < 1024:
            return f"{size:,.0f} {unit}"
        size /= 1024
    return f"{size:,.0f} TB"
