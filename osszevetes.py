import os
import unicodedata

KOMPONENS = "firefox"     # ezt írd át: openplc / rapidscada / firefox


# 1. Egy modell összes válaszát beolvassa, sorrendben, egyetlen listába
def beolvas(mappa):
    lista = []
    szam = 1
    while os.path.exists(mappa + "/" + KOMPONENS + "_" + str(szam) + ".txt"):
        with open(mappa + "/" + KOMPONENS + "_" + str(szam) + ".txt", encoding="utf-8") as f:
            szoveg = unicodedata.normalize("NFC", f.read())
        for sor in szoveg.replace("*", "").replace("\\", "").splitlines():
            if "Azonosító:" in sor:
                azonosito = sor.split("Azonosító:")[1].split()[0]
                lista.append({"id": azonosito, "erintett": ""})
            elif "Érintett-e:" in sor:
                lista[-1]["erintett"] = sor.split(":")[1].strip()
        szam = szam + 1
    return lista


claude = beolvas("valaszok")
gpt = beolvas("valaszok_chatgpt")
gemini = beolvas("valaszok_gemini")
print("Tételek száma:", len(claude), len(gpt), len(gemini))

# 2. Tételenként összehasonlítjuk a három modell döntését
claude_gpt = 0
claude_gemini = 0
gpt_gemini = 0
mindharom = 0
for i in range(len(claude)):
    c = claude[i]["erintett"]
    g = gpt[i]["erintett"]
    m = gemini[i]["erintett"]
    if not (claude[i]["id"] == gpt[i]["id"] == gemini[i]["id"]):
        print("FIGYELEM: eltérő azonosító a(z)", i + 1, ". tételnél")
    if c == g:
        claude_gpt = claude_gpt + 1
    if c == m:
        claude_gemini = claude_gemini + 1
    if g == m:
        gpt_gemini = gpt_gemini + 1
    if c == g == m:
        mindharom = mindharom + 1

n = len(claude)
print("Claude – ChatGPT egyezik:", claude_gpt, "/", n)
print("Claude – Gemini egyezik: ", claude_gemini, "/", n)
print("ChatGPT – Gemini egyezik:", gpt_gemini, "/", n)
print("Mindhárom egyezik:       ", mindharom, "/", n)

# 3. Hány tételt küld emberhez az egyes modell
for nev, lista in [("Claude", claude), ("ChatGPT", gpt), ("Gemini", gemini)]:
    db = 0
    for t in lista:
        if t["erintett"] != "nem":
            db = db + 1
    print(nev, "szerint emberi vizsgálat kell:", db)