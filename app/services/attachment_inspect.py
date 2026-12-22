"""Look inside attachments without opening or running them (static checks).

This is not a sandbox: nothing is executed. It reads the file's bytes to find
what often hides in scam attachments:

- Office files with macros, or that load a template from the internet
- PDFs with JavaScript, auto-run actions, launch commands or embedded files
- archives (zip) that contain programs or scripts, or are password-protected
- HTML attachments that show a login form or redirect to a website
- files whose content doesn't match their name (a program called invoice.pdf)

Only names and small text parts are read: archives are never unpacked, so a
"zip bomb" can't fill the disk.
"""

import io
import re
import zipfile

MAX_BYTES = 15_000_000
MAX_ZIP_ENTRIES = 500
MAX_XML_BYTES = 2_000_000
RUNNABLE = {"exe", "scr", "com", "pif", "bat", "cmd", "js", "jse", "vbs", "vbe", "wsf", "hta", "ps1", "msi",
            "lnk", "iso", "img", "vhd", "jar", "dll", "cpl", "reg", "html", "htm", "svg", "one"}
DOCUMENT_EXTENSIONS = {"pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "rtf", "txt", "jpg", "jpeg", "png"}


def _finding(code: str, title: str, detail: str, points: int) -> dict:
    return {"code": code, "title": title, "detail": detail, "points": points}


def _extension(name: str) -> str:
    return name.rsplit(".", 1)[-1].casefold() if "." in name else ""


def _office_zip(name: str, archive: zipfile.ZipFile) -> list[dict]:
    found = []
    names = archive.namelist()
    if any(item.casefold().endswith("vbaproject.bin") for item in names):
        found.append(_finding("attachment_macros", "Attachment contains macros",
                              f"{name} has macros: code that can run when you click \"Enable content\".", 40))
    for item in names:
        if item.casefold().endswith(".rels") and archive.getinfo(item).file_size < MAX_XML_BYTES:
            text = archive.read(item).decode("utf-8", "replace")
            if re.search(r'TargetMode="External"', text) and re.search(r"attachedTemplate|oleObject", text, re.I):
                found.append(_finding("attachment_remote_template", "Document loads content from the internet",
                                      f"{name} fetches a template or object from a website when opened.", 40))
                break
    return found


def _zip(name: str, archive: zipfile.ZipFile) -> list[dict]:
    infos = archive.infolist()[:MAX_ZIP_ENTRIES]
    found = []
    if any(info.flag_bits & 0x1 for info in infos):
        found.append(_finding("attachment_encrypted_archive", "Password-protected archive",
                              f"{name} is locked with a password, which hides its contents from scanners.", 30))
    runnable = [info.filename for info in infos if _extension(info.filename) in RUNNABLE]
    if runnable:
        shown = ", ".join(sorted(runnable)[:3])
        found.append(_finding("attachment_archive_program", "Archive contains a program or script",
                              f"{name} contains {shown}, which can run code on your computer.", 50))
    return found


def _pdf(name: str, data: bytes) -> list[dict]:
    found = []
    if re.search(rb"/JavaScript|/JS\s*[(<\[/]", data):
        found.append(_finding("attachment_pdf_script", "PDF contains JavaScript",
                              f"{name} has scripts; normal invoices and letters don't need them.", 30))
    if re.search(rb"/Launch", data):
        found.append(_finding("attachment_pdf_launch", "PDF tries to start a program",
                              f"{name} contains a command to launch another program.", 40))
    if re.search(rb"/EmbeddedFile", data):
        found.append(_finding("attachment_pdf_embedded", "PDF has a file hidden inside",
                              f"{name} carries another file inside it.", 20))
    if found and re.search(rb"/OpenAction|/AA\s*<<", data):
        found.append(_finding("attachment_pdf_autorun", "PDF runs something when opened",
                              f"{name} starts an action as soon as it's opened.", 15))
    return found


def _html(name: str, data: bytes) -> list[dict]:
    text = data[:MAX_XML_BYTES].decode("utf-8", "replace").casefold()
    if re.search(r'<input[^>]+type=["\']?password', text) or ("<form" in text and "password" in text):
        return [_finding("attachment_html_login", "Attachment is a login page",
                         f"{name} opens a sign-in form on your computer: a common way to steal passwords.", 50)]
    if re.search(r"window\.location|http-equiv=[\"']?refresh|document\.location", text):
        return [_finding("attachment_html_redirect", "Attachment sends you to a website",
                         f"{name} redirects to a website as soon as it's opened.", 30)]
    return []


def inspect_attachment(filename: str, data: bytes) -> list[dict]:
    """Static findings for one attachment. Never raises on odd or broken files."""
    if not data or len(data) > MAX_BYTES:
        return []
    name = filename or "attachment"
    extension = _extension(name)
    found: list[dict] = []
    try:
        if data[:2] == b"MZ" and extension in DOCUMENT_EXTENSIONS:
            found.append(_finding("attachment_disguised_program", "Program disguised as a document",
                                  f"{name} is really a Windows program, not a {extension.upper()} file.", 60))
        if data[:4] == b"PK\x03\x04":
            with zipfile.ZipFile(io.BytesIO(data)) as archive:
                if "[Content_Types].xml" in archive.namelist():
                    found += _office_zip(name, archive)
                else:
                    found += _zip(name, archive)
        elif data[:8] == b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1":  # old Office (OLE) format
            if b"_VBA_PROJECT" in data or b"VBA\x00" in data or b"Attribute VB_" in data:
                found.append(_finding("attachment_macros", "Attachment contains macros",
                                      f"{name} has macros: code that can run when you click \"Enable content\".", 40))
        elif data[:5] == b"%PDF-":
            found += _pdf(name, data)
        elif extension in {"html", "htm", "shtml", "svg"} or data.lstrip()[:15].lower().startswith((b"<!doctype html", b"<html")):
            found += _html(name, data)
    except (zipfile.BadZipFile, zipfile.LargeZipFile, KeyError, ValueError, OSError):
        found.append(_finding("attachment_broken", "Attachment looks damaged",
                              f"{name} couldn't be read normally; damaged files are sometimes used to slip past scanners.", 10))
    return found
