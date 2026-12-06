#!/usr/bin/env python3
"""Post-process footers: explicit PAGE field format switches per section,
and strip empty <w:pgNumType/> from the cover section."""
import zipfile, shutil, re, os

path = "/home/z/my-project/download/JevilRAT_analysis/JevilRAT_Analysis_Report.docx"
tmp = path + ".tmp"
shutil.copy(path, tmp)

zin = zipfile.ZipFile(tmp, "r")
names = zin.namelist()
docxml = zin.read("word/document.xml").decode("utf-8")

# find section order: sectPr elements appear in doc order (cover, frontmatter, body)
# footer refs: rIdX -> footerN.xml mapping via document.xml.rels
rels = zin.read("word/_rels/document.xml.rels").decode("utf-8")
rid2file = dict(re.findall(r'Id="(rId\d+)"[^>]*Target="(footer\d+\.xml)"', rels))

# find footerReference ids in order of sectPr appearance
sect_footers = re.findall(r'<w:footerReference w:type="default" r:id="(rId\d+)"/>', docxml)
print("footer refs in doc order:", sect_footers, "->", [rid2file.get(r) for r in sect_footers])

# Section 1 = cover (should have none), section 2 = front matter (ROMAN), section 3 = body (arabic)
uniq = []
for r in sect_footers:
    f = rid2file.get(r)
    if f and f not in uniq:
        uniq.append(f)
print("unique footer files:", uniq)

patch = {}
if len(uniq) >= 2:
    patch[uniq[0]] = "ROMAN"
    for f in uniq[1:]:
        patch[f] = "arabic"
else:
    print("WARN: unexpected footer count")

docxml = docxml.replace("<w:pgNumType/>", "")

zout = zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED)
for name in names:
    data = zin.read(name)
    if name == "word/document.xml":
        data = docxml.encode("utf-8")
    elif name.startswith("word/footer") and name.endswith(".xml"):
        base = name.split("/")[-1]
        if base in patch:
            s = data.decode("utf-8")
            fmt = patch[base]
            s2 = re.sub(r'(<w:instrText[^>]*>)\s*PAGE\s*(</w:instrText>)',
                        r'\1 PAGE \\* ' + fmt + r' \\* MERGEFORMAT \2', s)
            if s2 != s:
                print(f"patched {base} -> {fmt}")
            data = s2.encode("utf-8")
    zout.writestr(name, data)
zout.close(); zin.close(); os.remove(tmp)
print("footer post-processing done")
