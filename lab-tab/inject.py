"""Add the Threat watch tab to a copy of the SSVC-DR lab page.

  python lab-tab/inject.py LAB_IN.html FEED.json OUT.html [--preview]

--preview opens the page on the Threat watch tab (for the published preview only).
Every replacement must match exactly once, so a changed lab fails loudly.
"""
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))


def once(src, old, new):
    n = src.count(old)
    if n != 1:
        raise SystemExit(f"expected 1 match, found {n}: {old[:70]!r}")
    return src.replace(old, new)


def main(lab_in, feed_path, out, preview=False):
    src = open(lab_in, encoding="utf-8").read()
    feed = json.load(open(feed_path, encoding="utf-8"))
    tab = open(os.path.join(HERE, "watch.html"), encoding="utf-8").read()
    js = open(os.path.join(HERE, "watch.js"), encoding="utf-8").read()
    js = js.replace("__TW_DEMO__", json.dumps(feed, ensure_ascii=False, separators=(",", ":")).replace("</", "<\\/"))

    src = once(src, '<a href="#audit" data-v="audit">Audit trail</a>',
               '<a href="#audit" data-v="audit">Audit trail</a>\n<a href="#watch" data-v="watch">Threat watch</a>')
    src = once(src, "</main>", tab + "\n</main>")
    src = once(src, 'const VIEWS=["lab","cases","exp","reader","audit"];',
               'const VIEWS=["lab","cases","exp","reader","audit","watch"];')
    src = once(src, 'if(v==="reader")renderReader()}', 'if(v==="reader")renderReader();if(v==="watch")renderWatch()}')
    src = once(src, '{label:"Audit trail",accelerator:"CmdOrCtrl+5",click:go("#audit")}',
               '{label:"Audit trail",accelerator:"CmdOrCtrl+5",click:go("#audit")},'
               '{label:"Threat watch",accelerator:"CmdOrCtrl+6",click:go("#watch")}')
    src = once(src, "a release-notes reader under attack, and a signed audit trail.",
               "a release-notes reader under attack, a signed audit trail, and a threat watch fed by OpenCTI.")
    boot = "libOptions();toInputs();markPresets();renderLab();route();"
    pre = 'if(!location.hash)history.replaceState(null,"","#watch");\n' if preview else ""
    src = once(src, boot, js + "\n" + pre + boot)
    open(out, "w", encoding="utf-8").write(src)
    print(f"wrote {out} ({len(src)} bytes)")


if __name__ == "__main__":
    a = [x for x in sys.argv[1:] if not x.startswith("--")]
    main(*a, preview="--preview" in sys.argv)
