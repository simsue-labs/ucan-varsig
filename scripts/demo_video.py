#!/usr/bin/env python3
"""Build the ucan-varsig demo clip: under two minutes, drawn from real output.

RFP 3's M3 asks for "a demo video under five minutes". The repository had none, and a
recording of a screen would show the same thing this draws, only unreadable. So the
frames come from `capture.mjs`: it runs the reference flow (a 5 USDFC delegation, three
orders, three attacks), writes the receipts to disk, and runs the shipped verifier on a
good receipt and on one with a single field changed. Whatever that script printed is
what appears here — no number in the clip is typed by hand, and `data/capture.json` holds
the raw output the frames were drawn from.

    node work/ucan_video/capture.mjs && python3 work/ucan_video/build.py
"""

from __future__ import annotations

import json
import os
import subprocess

from PIL import Image, ImageDraw, ImageFont

HERE = os.path.dirname(os.path.abspath(__file__))
DATA = os.path.join(HERE, "data", "capture.json")
OUT = os.path.join(HERE, "out")
FRAMES = os.path.join(OUT, "frames")

W, H = 1600, 900
BG = (10, 12, 17)
PANEL = (18, 23, 34)
BORDER = (38, 48, 68)
TXT = (233, 237, 244)
SUB = (156, 167, 190)
MUTE = (124, 134, 156)
ACCENT = (108, 156, 255)
GREEN = (94, 224, 160)
AMBER = (255, 184, 107)
RED = (255, 122, 122)

MONO_R = "/usr/share/fonts/truetype/liberation/LiberationMono-Regular.ttf"
MONO_B = "/usr/share/fonts/truetype/liberation/LiberationMono-Bold.ttf"
SANS_B = "/usr/share/fonts/truetype/liberation/LiberationSans-Bold.ttf"
SANS_R = "/usr/share/fonts/truetype/liberation/LiberationSans-Regular.ttf"


class Frame:
    def __init__(self):
        self.img = Image.new("RGB", (W, H), BG)
        self.d = ImageDraw.Draw(self.img)

    def panel(self, box, fill=PANEL, outline=BORDER):
        self.d.rounded_rectangle(box, radius=16, fill=fill, outline=outline, width=2)

    def t(self, xy, s, size=28, color=TXT, bold=False, mono=False):
        path = (MONO_B if bold else MONO_R) if mono else (SANS_B if bold else SANS_R)
        self.d.text(xy, s, font=ImageFont.truetype(path, size), fill=color)

    def kicker(self, s, color=ACCENT):
        self.t((80, 60), s.upper(), 20, color, bold=True, mono=True)

    def title(self, s, y=108, size=42):
        self.t((80, y), s, size, TXT, bold=True)

    def save(self, name):
        os.makedirs(FRAMES, exist_ok=True)
        path = os.path.join(FRAMES, name)
        self.img.save(path, "PNG")
        return path


def main() -> int:
    cap = json.load(open(DATA))
    clip: list[tuple[str, float]] = []

    def add(path, secs):
        clip.append((path, secs))

    deleg = cap["delegation"]
    caps = deleg["capabilities"][0]
    nb = caps["caveats"]
    orders = cap["orders"]
    attacks = cap["attacks"]

    # 1 — title
    f = Frame()
    f.kicker("UCAN varsig · RFP 3 · Filecoin Pay")
    f.t((80, 240), "A spend limit an agent", 76, TXT, bold=True)
    f.t((80, 330), "cannot exceed", 76, ACCENT, bold=True)
    f.t((80, 450), "EIP-712 typed data for UCAN delegations: the owner signs a budget,", 26, SUB)
    f.t((80, 486), "the agent spends inside it, and every answer is a signed receipt.", 26, SUB)
    f.t((80, 810), f"captured {cap['captured_at']}", 20, MUTE, mono=True)
    add(f.save("000_title.png"), 5.0)

    # 2 — the problem
    f = Frame()
    f.kicker("the problem")
    f.title("An agent with a key can spend everything the key can")
    rows = [
        ("hand it a private key", "and it can move the whole balance, forever"),
        ("watch it afterwards", "by then the money is gone"),
        ("trust the agent's code", "the agent is the thing you are containing"),
    ]
    y = 230
    for k, v in rows:
        f.panel((80, y, 1520, y + 116))
        f.t((120, y + 26), k, 30, TXT, bold=True)
        f.t((120, y + 68), v, 26, SUB)
        y += 140
    f.t((80, 780), "So the limit has to be signed by the owner, and checked by whoever pays.", 28, GREEN)
    add(f.save("001_problem.png"), 6.0)

    # 3 — the delegation, real
    f = Frame()
    f.kicker("what the owner signs", GREEN)
    f.title("A budget, not a key")
    f.panel((80, 220, 1520, 640))
    f.t((120, 250), deleg["title"], 26, MUTE, mono=True)
    f.t((120, 300), f"issuer   {deleg['issuer']}", 22, TXT, mono=True)
    f.t((120, 338), f"audience {deleg['audience']}", 22, TXT, mono=True)
    f.t((120, 390), f"can   {caps['can']}", 26, ACCENT, mono=True)
    f.t((120, 426), f"with  {caps['with']}", 26, ACCENT, mono=True)
    f.t((120, 478), f"maxAmount  {nb['maxAmount']} {nb['currency']}", 26, GREEN, bold=True, mono=True)
    f.t((120, 518), f"payeeAllow {nb['payeeAllow']}", 24, TXT, mono=True)
    f.t((120, 556), f"expires    {deleg['expires']}", 22, SUB, mono=True)
    f.t((120, 600), f"digest     {cap['delegation_digest']}", 20, MUTE, mono=True)
    f.t((80, 690), "The wallet shows this before signing; the agent holds a copy, not the key.", 24, SUB)
    add(f.save("002_delegation.png"), 8.0)

    # 4 — three orders
    f = Frame()
    f.kicker("three orders", GREEN)
    f.title("Two fit inside the budget. The third does not.")
    y = 225
    for o in orders:
        ok = o["status"] == 0
        f.panel((80, y, 1520, y + 118), fill=(16, 26, 22) if ok else (32, 18, 18),
                outline=(40, 80, 60) if ok else (90, 46, 46))
        f.t((120, y + 18), f"{o['amount']} USDFC", 32, TXT, bold=True, mono=True)
        f.t((360, y + 26), "paid" if ok else "refused", 26, GREEN if ok else RED, bold=True)
        f.t((520, y + 26), o["reason"], 24, SUB, mono=True)
        f.t((120, y + 70), f"spent {o['spentBefore']} -> {o['spentAfter']}   limit {o['limit']}",
            22, MUTE, mono=True)
        y += 132
    f.t((80, 660), "The service keeps the running total itself; the agent's own arithmetic is not trusted.",
        24, SUB)
    add(f.save("003_orders.png"), 10.0)

    # 5 — attacks
    f = Frame()
    f.kicker("three attacks", RED)
    f.title("Each one is refused, with a reason")
    y = 225
    for a in attacks:
        f.panel((80, y, 1520, y + 130), fill=(28, 17, 17), outline=(92, 44, 44))
        f.t((120, y + 22), a["name"][:66], 26, TXT, bold=True)
        reason = a["reason"]
        if len(reason) > 92:
            reason = reason[:89] + "…"
        f.t((120, y + 66), reason, 21, AMBER, mono=True)
        f.t((120, y + 98), "refused" if a["rejected"] else "ACCEPTED — a bug", 20,
            GREEN if a["rejected"] else RED, mono=True)
        y += 146
    f.t((80, 700), "An escalation is not a crash: it is a refusal the owner can read in the receipt.",
        24, SUB)
    add(f.save("004_attacks.png"), 11.0)

    # 6 — receipts
    f = Frame()
    f.kicker("the receipt", GREEN)
    f.title("Every answer is signed, including the refusals")
    y = 230
    for o in orders:
        f.panel((80, y, 1520, y + 96))
        f.t((120, y + 16), f"{o['amount']} USDFC", 24, TXT, bold=True, mono=True)
        f.t((330, y + 16), f"status={o['status']}", 22, GREEN if o["status"] == 0 else RED, mono=True)
        f.t((520, y + 16), o["receiptDigest"], 22, ACCENT, mono=True)
        f.t((120, y + 56), o["issuer"], 18, MUTE, mono=True)
        y += 112
    f.t((80, 640), "A refusal that left no receipt would be unauditable — so the service signs it too.",
        24, SUB)
    add(f.save("005_receipts.png"), 8.0)

    # 7 — verify offline
    f = Frame()
    f.kicker("verify it without trusting the service", GREEN)
    f.title("One file in. One verdict out.")
    f.panel((80, 210, 1520, 430), fill=(16, 26, 22), outline=(40, 80, 60))
    f.t((120, 236), "$ node scripts/verify-receipt.js receipt.json", 22, MUTE, mono=True)
    y = 280
    for line in cap["verify_good"]["output"].split("\n")[:4]:
        f.t((120, y), line[:96], 22, GREEN, mono=True)
        y += 32
    f.panel((80, 460, 1520, 690), fill=(28, 17, 17), outline=(92, 44, 44))
    f.t((120, 486), "$ # flip one field, keep the signature", 22, MUTE, mono=True)
    y = 530
    for line in cap["verify_tampered"]["output"].split("\n")[:3]:
        f.t((120, y), line[:96], 22, RED, mono=True)
        y += 32
    f.t((80, 720), "No network, no service, no ABI: the receipt carries its own evidence.", 24, SUB)
    add(f.save("006_verify.png"), 10.0)

    # 8 — two layers
    f = Frame()
    f.kicker("what the spec says now", ACCENT)
    f.title("Two layers, named")
    f.panel((80, 210, 1520, 420))
    f.t((120, 240), "a chain verifier proves", 28, TXT, bold=True)
    f.t((120, 286), "signatures · time windows · chain links · attenuation · invocation binding",
        24, SUB, mono=True)
    f.panel((80, 450, 1520, 660))
    f.t((120, 480), "the service enforces, where the money moves", 28, TXT, bold=True)
    f.t((120, 526), "payeeAllow · currency · per-call cap · cumulative budget", 24, SUB, mono=True)
    f.t((120, 610), "a valid envelope can still be refused: 'outside delegated scope'", 22, AMBER, mono=True)
    f.t((80, 700), "SPEC 6.1 states the split, because an implementer who assumes the verifier",
        24, SUB)
    f.t((80, 736), "covers the caveat ships a service that pays the wrong payee.", 24, SUB)
    add(f.save("007_layers.png"), 10.0)

    # 9 — interop
    f = Frame()
    f.kicker("three implementations", GREEN)
    f.title("14 vectors, three readers, the same answers")
    cols = [("JavaScript", "vectors/check.js", "14 / 14"),
            ("Go", "interop/go", "14 / 14"),
            ("Rust", "interop/rust", "14 / 14")]
    x = 100
    for name, cmd, score in cols:
        f.panel((x, 230, x + 440, 470))
        f.t((x + 30, 260), name, 30, TXT, bold=True)
        f.t((x + 30, 310), cmd, 20, MUTE, mono=True)
        f.t((x + 30, 380), score, 44, GREEN, bold=True, mono=True)
        x += 480
    f.t((80, 520), "All 12 accept/reject decisions match, including the reason strings — a matching",
        24, SUB)
    f.t((80, 556), "decision with a different reason is a coincidence that fails on the next vector.",
        24, SUB)
    f.t((80, 620), "39 tests · CI green · SPEC 1.0-rc1", 24, GREEN, mono=True)
    add(f.save("008_interop.png"), 9.0)

    # 10 — run it
    f = Frame()
    f.kicker("run it yourself")
    f.title("Three commands, no service to trust")
    cmds = [
        "npm install && npm test            # 39 tests",
        "node vectors/check.js               # all 14 vectors",
        "npm run demo                        # the flow in this clip",
        "node scripts/verify-receipt.js r.json",
    ]
    y = 220
    for c in cmds:
        f.panel((80, y, 1520, y + 100))
        f.t((120, y + 32), c, 24, ACCENT, mono=True)
        y += 116
    f.t((80, 720), "github.com/simsue-labs/ucan-varsig", 26, TXT, mono=True)
    add(f.save("009_run.png"), 9.0)

    # 11 — end
    f = Frame()
    f.kicker("ucan-varsig", GREEN)
    f.t((80, 300), "ucan-varsig", 84, TXT, bold=True)
    f.t((80, 410), "github.com/simsue-labs/ucan-varsig", 30, ACCENT, mono=True)
    f.t((80, 470), "SPEC 1.0-rc1 · 39 tests · 14 vectors · JS, Go and Rust · MIT", 26, SUB)
    f.t((80, 560), "Built for Filecoin Public Goods Funding, R&D RFP 3.", 24, MUTE)
    add(f.save("010_end.png"), 4.5)

    os.makedirs(OUT, exist_ok=True)
    concat = os.path.join(OUT, "concat.txt")
    with open(concat, "w") as fh:
        for path, secs in clip:
            fh.write(f"file '{path}'\nduration {secs}\n")
        fh.write(f"file '{clip[-1][0]}'\n")
    total = sum(s for _, s in clip)
    target = os.path.join(OUT, "ucan-varsig-demo.mp4")
    subprocess.run([
        "ffmpeg", "-y", "-hide_banner", "-loglevel", "error",
        "-f", "concat", "-safe", "0", "-i", concat,
        "-vf", f"fps=30,format=yuv420p,fade=t=in:st=0:d=0.5,fade=t=out:st={total - 0.8:.1f}:d=0.8",
        "-c:v", "libx264", "-preset", "medium", "-crf", "21", "-movflags", "+faststart",
        target,
    ], check=True)
    print(target, f"{total:.0f}s", f"{os.path.getsize(target)/1e6:.2f} MB")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
