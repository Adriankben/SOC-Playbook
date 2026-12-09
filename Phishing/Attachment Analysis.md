# Attachment Analysis (Office, PDF and other documents)

Do this in an isolated analysis VM (REMnux has every tool below preinstalled). For executables see [Static Analysis: Executables](../Malware%20Analysis/Static%20Analysis%20-%20Executables.md).

## 1. Confirm the real file type

The extension can lie, so check the content:

```bash
file suspicious.doc
file suspicious.pdf
sha256sum suspicious.*           # record hashes before you start
```

## 2. Strings

```bash
strings -n 8 suspicious.file
strings -n 8 suspicious.file | grep -iE 'https?://'
strings -n 8 suspicious.file | grep -iE 'powershell|cmd\.exe|mshta|wscript|frombase64|downloadstring'
```

## 3. Office documents with macros (oletools / oledump)

### Quick verdict

```bash
oleid suspicious.doc             # VBA present? encrypted? external relationships?
mraptor suspicious.doc           # flags macros that auto-run AND write/execute
olevba suspicious.doc            # extract VBA, list AutoOpen/Document_Open, suspicious keywords and IOCs
olevba --decode suspicious.doc   # also show decoded hex/Base64/StrReverse strings
```

### Stream-level analysis with oledump.py (Didier Stevens)

```bash
oledump.py suspicious.doc                         # list streams
oledump.py suspicious.doc | grep -E ':\s+M\s'      # only streams containing macro code
oledump.py suspicious.doc -s 8 -v                 # decompress and show VBA in stream 8
oledump.py suspicious.doc -s 8 -d > stream8.bin   # dump raw stream to a file
oledump.py suspicious.doc -s 8 -x                 # hex dump of stream 8
```

In the oledump listing, `M` means the stream contains VBA **code**, and `m` means it only contains attribute lines (no code). Filtering on the indicator column rather than grepping for any `M` avoids matching stream names. `.docm`/`.xlsm` (zip-based) files work too; their stream indexes have a letter prefix such as `A3:`.

### Macro-less Office attacks

```bash
unzip -l suspicious.docx                               # .docx/.xlsx are zip files
unzip -p suspicious.docx word/_rels/settings.xml.rels  # remote template injection: Target="http..."
rtfobj suspicious.rtf                                  # embedded OLE objects in RTF (equation-editor exploits)
```

## 4. PDF (pdfid / pdf-parser)

```bash
pdfid.py suspicious.pdf
```

`pdfid` only counts keywords; it doesn't decode anything. Non-zero counts for these deserve a closer look:

| Keyword | Meaning |
|---|---|
| `/JavaScript`, `/JS` | Embedded JavaScript |
| `/OpenAction`, `/AA` | Something runs automatically on open |
| `/Launch` | Launches a program or file |
| `/EmbeddedFile` | File attached inside the PDF |
| `/RichMedia` | Flash / media content |
| `/URI` | Links (most phishing PDFs just contain a link or QR code) |

```bash
pdf-parser.py --search javascript suspicious.pdf      # find objects with JavaScript
pdf-parser.py --object 12 --filter --raw suspicious.pdf   # decompress and show object 12
```

## 5. Other common phishing formats

| Format | Tool / check |
|---|---|
| `.lnk` | `LECmd.exe -f file.lnk` (Eric Zimmerman) or `lnkparse file.lnk`: look at the target and arguments |
| `.iso` / `.img` / `.vhd` | `7z l file.iso`: list contents without mounting |
| `.one` (OneNote) | `onedump.py file.one`: extract embedded files |
| `.html` / `.svg` | Open in a text editor. Look for `atob(`, `Blob`, `eval(`, `document.write`, `window.location` |
| `.js` / `.vbs` / `.hta` | Text editor plus CyberChef to deobfuscate; never double-click |
| Password-protected archive | Extract with the password from the email body inside the VM |

## Workflow example

1. Check the real file type: `file sample.pdf`
2. Hash it and look up the hash (don't upload yet)
3. Triage: `pdfid.py sample.pdf` or `oleid` / `mraptor` / `olevba sample.doc`
4. Deep dive on anything flagged: `pdf-parser.py --search javascript`, `oledump.py -s <n> -v`
5. Extract and defang IOCs (URLs, domains, dropped file names) and hand them to [Content Examination](Content%20Examination.md) Step 4
