"""
SBOM-alapú sérülékenységi találatok szűrése és MI-támogatott priorizálása
(Szakdolgozat, 6. fejezet)

Működés:
  1. Beolvassa a Grype JSON-kimenetét.
  2. Kiszűri a fejlesztési, teszt- és build-környezet függőségeit (fájlhely alapján),
     majd összevonja az ugyanarra a csomagverzióra vonatkozó ismétlődő találatokat.
  3. A megmaradt tételekből a rendszerleírással együtt promptokat készít (promptok/).
  4. A promptokat kézzel kell elküldeni a nyelvi modellnek, a válaszokat a valaszok/
     mappába menteni, majd a programot újra futtatni.
  5. Beolvassa a válaszokat, és eredménytáblázatot készít (eredmeny_<NEV>.csv),
     a szabályalapú prioritással összevetve.

Komponens váltásakor a FAJL, NEV és KOMPONENS beállítást kell módosítani.
"""

import json
import os
import unicodedata

# --- Beállítások ---
FAJL = "grype_eredmeny.json"                                  # a Grype kimenete
NEV = "firefox_v2"                                            # a kimeneti fájlok neve
KOMPONENS = "Operátori munkaállomás – Mozilla Firefox 159.0"  # a promptba kerülő komponensnév
CSOMAG_MERET = 20                                             # ennyi tétel kerül egy promptba

# Fejlesztési, teszt- és build-környezetre utaló mappanevek
FEJLESZTOI_MAPPAK = ["testing", "test", "tests", "devtools", "taskcluster", "tools",
                     "mobile", "build", "benchmarks", "PerformanceTests", "fuzzing",
                     "examples", "docs", "scripts", ".github", "ci"]


def fejlesztoi_utvonal(hely):
    """Igaz, ha a fájlhely alapján a csomag nem része a futó terméknek."""
    for mappa in hely.split("/"):
        if mappa in FEJLESZTOI_MAPPAK:
            return True
    # A Firefox build-rendszerének Python-csomagjai
    if hely.startswith("/third_party/python/"):
        return True
    # Beágyazott Rust-függőségek saját lockfájljai: a Cargo ezeket nem használja
    # a Firefox fordításakor (2. változat)
    if hely.startswith("/third_party/rust/") and hely.endswith("Cargo.lock"):
        return True
    return False


def tetel_szoveg(tetel):
    """Egy összevont tétel adatai a promptba illeszthető szövegként."""
    helyek = ", ".join(tetel["helyek"][:5])
    if len(tetel["helyek"]) > 5:
        helyek = helyek + " (és még " + str(len(tetel["helyek"]) - 5) + " helyen)"
    kev = "igen" if tetel["kev"] else "nem"
    return ("Csomag: " + tetel["csomag"] + " " + tetel["verzio"] + "\n"
            + "Fájlhely: " + helyek + "\n"
            + "Azonosító: " + tetel["azonosito"] + "\n"
            + "CVSS alappontszám: " + tetel["cvss"] + "\n"
            + "EPSS: " + tetel["epss"] + "   CISA KEV: " + kev
            + "   Javított verzió: " + tetel["javitas"] + "\n"
            + "Leírás: " + tetel["leiras"] + "\n")


def szabaly_prioritas(tetel):
    """MI nélküli összehasonlító prioritás: KEV, illetve a CVSS 3.1 minősítési sávjai."""
    if tetel["kev"]:
        return "kritikus"
    if tetel["cvss"] == "nincs adat":
        return "közepes"
    pontszam = float(tetel["cvss"].split()[0])
    if pontszam >= 9.0:
        return "kritikus"
    if pontszam >= 7.0:
        return "magas"
    if pontszam >= 4.0:
        return "közepes"
    return "alacsony"


# =============================================================================
# 1. Beolvasás
# =============================================================================
with open(FAJL, encoding="utf-8") as f:
    talalatok = json.load(f)["matches"]
print("Találatok száma:", len(talalatok))


# =============================================================================
# 2. Szűrés és összevonás
# =============================================================================
csoportok = {}       # kulcs: (azonosító, csomag, verzió)
kiszurt_lista = []

for t in talalatok:
    hely = t["artifact"]["locations"][0]["path"]

    if fejlesztoi_utvonal(hely):
        kiszurt_lista.append(t["vulnerability"]["id"] + " " + t["artifact"]["name"]
                             + " " + t["artifact"]["version"] + " - " + hely)
        continue

    # A GHSA-azonosító helyett a kapcsolódó CVE-azonosítót használjuk, ha van
    azonosito = t["vulnerability"]["id"]
    for kapcsolodo in t.get("relatedVulnerabilities", []):
        if kapcsolodo["id"].startswith("CVE-"):
            azonosito = kapcsolodo["id"]

    csomag = t["artifact"]["name"]
    verzio = t["artifact"]["version"]
    kulcs = (azonosito, csomag, verzio)

    if kulcs not in csoportok:
        v = t["vulnerability"]
        kapcsolodok = t.get("relatedVulnerabilities", [])

        # CVSS 3.1: elsőként az NVD-adat, ha nincs, a Grype saját adata
        cvss = "nincs adat"
        for forras in kapcsolodok + [v]:
            for c in forras.get("cvss", []):
                if c["version"] == "3.1" and cvss == "nincs adat":
                    cvss = str(c["metrics"]["baseScore"]) + " (" + c["vector"] + ")"

        epss = "nincs adat"
        if v.get("epss"):
            epss = str(round(v["epss"][0]["epss"] * 100, 2)) + "%"

        kev = bool(v.get("knownExploited"))
        javitas = ", ".join(v.get("fix", {}).get("versions", [])) or "nincs"

        # Az NVD részletesebb leírása, ha van; legfeljebb 1500 karakter
        leiras = v.get("description", "")
        for forras in kapcsolodok:
            if forras.get("description"):
                leiras = forras["description"]
        leiras = " ".join(leiras.split())[:1500]

        csoportok[kulcs] = {"azonosito": azonosito, "csomag": csomag, "verzio": verzio,
                            "helyek": [], "cvss": cvss, "epss": epss, "kev": kev,
                            "javitas": javitas, "leiras": leiras}

    csoportok[kulcs]["helyek"].append(hely)

with open("kiszurt_" + NEV + ".txt", "w", encoding="utf-8") as f:
    for sor in kiszurt_lista:
        f.write(sor + "\n")

print("Kiszűrve (fejlesztői/teszt/build):", len(kiszurt_lista), "-> kiszurt_" + NEV + ".txt")
print("Szűrés után megmaradt:", len(talalatok) - len(kiszurt_lista))
print("Összevonás után:", len(csoportok))


# =============================================================================
# 3. Promptok készítése
# =============================================================================
with open("rendszerleiras.txt", encoding="utf-8") as f:
    rendszerleiras = f.read()

# A válasz formátuma kötött, mert az 5. lépés ez alapján olvassa vissza
FELADAT = """FELADAT
Te egy villamosenergia-rendszerekkel foglalkozó OT-kiberbiztonsági elemző vagy.
Egy automatikus sérülékenységvizsgáló (Grype) az alábbi találatokat jelezte erre a komponensre:
""" + KOMPONENS + """
A fenti rendszerleírás alapján értékeld mindegyiket külön, és pontosan ebben a formában válaszolj:

[Találat sorszáma]. Azonosító: ...
Érintett-e: igen / nem / emberi vizsgálat kell
Prioritás: kritikus / magas / közepes / alacsony / nem releváns
Indoklás: legfeljebb 3 mondat
"""

tetelek = list(csoportok.values())
os.makedirs("promptok", exist_ok=True)

prompt_db = 0
for eleje in range(0, len(tetelek), CSOMAG_MERET):
    prompt_db = prompt_db + 1
    szoveg = rendszerleiras + "\n\n" + FELADAT
    sorszam = 1
    for tetel in tetelek[eleje:eleje + CSOMAG_MERET]:
        szoveg = szoveg + "\n" + str(sorszam) + ". TALÁLAT\n" + tetel_szoveg(tetel)
        sorszam = sorszam + 1
    with open("promptok/" + NEV + "_" + str(prompt_db) + ".txt", "w", encoding="utf-8") as f:
        f.write(szoveg)

print(prompt_db, "prompt elkészült a promptok mappában")


# =============================================================================
# 4. (Kézi lépés) A promptok elküldése, a válaszok mentése: valaszok/<NEV>_<n>.txt
# 5. A válaszok beolvasása
# =============================================================================
for szam in range(1, prompt_db + 1):
    fajlnev = "valaszok/" + NEV + "_" + str(szam) + ".txt"
    if not os.path.exists(fajlnev):
        print("Hiányzik:", fajlnev)
        continue

    with open(fajlnev, encoding="utf-8") as f:
        # Ékezetek egységesítése (macOS) és a félkövér jelölés eltávolítása
        szoveg = unicodedata.normalize("NFC", f.read())
    sorok = szoveg.replace("**", "").splitlines()

    aktualis = None
    for sor in sorok:
        sor = sor.strip()
        if "Azonosító:" in sor and sor.split(".")[0].isdigit():
            # Új tétel, pl. "3. Azonosító: CVE-..." -> index a teljes listában
            sorszam = int(sor.split(".")[0])
            aktualis = tetelek[(szam - 1) * CSOMAG_MERET + (sorszam - 1)]
            if aktualis["azonosito"] not in sor:
                print("FIGYELEM:", fajlnev, sorszam, ". válasz azonosítója nem egyezik:",
                      aktualis["azonosito"])
        elif aktualis is not None and sor.startswith("Érintett-e:"):
            aktualis["mi_erintett"] = sor.split(":", 1)[1].strip()
        elif aktualis is not None and sor.startswith("Prioritás:"):
            aktualis["mi_prioritas"] = sor.split(":", 1)[1].strip()
        elif aktualis is not None and sor.startswith("Indoklás:"):
            aktualis["mi_indoklas"] = sor.split(":", 1)[1].strip()


# =============================================================================
# 6. Eredménytáblázat és összesítés
# =============================================================================
# Pontosvesszős CSV, UTF-8 BOM-mal, hogy a magyar Excel helyesen nyissa meg
with open("eredmeny_" + NEV + ".csv", "w", encoding="utf-8-sig") as f:
    f.write("Sorszám;Azonosító;Csomag;Verzió;Fájlhely;CVSS;EPSS;KEV;"
            "Szabály szerinti prioritás;MI: érintett-e;MI: prioritás;MI: indoklás\n")
    sorszam = 1
    for tetel in tetelek:
        mezok = [str(sorszam), tetel["azonosito"], tetel["csomag"], tetel["verzio"],
                 tetel["helyek"][0], tetel["cvss"].split()[0], tetel["epss"],
                 "igen" if tetel["kev"] else "nem", szabaly_prioritas(tetel),
                 tetel.get("mi_erintett", "nincs válasz"),
                 tetel.get("mi_prioritas", ""), tetel.get("mi_indoklas", "")]
        f.write(";".join(m.replace(";", ",") for m in mezok) + "\n")
        sorszam = sorszam + 1

print()
print("Az MI értékelése (" + str(len(tetelek)) + " tétel):")
for ertek in ["igen", "emberi vizsgálat kell", "nem", "nincs válasz"]:
    db = 0
    for tetel in tetelek:
        if tetel.get("mi_erintett", "nincs válasz") == ertek:
            db = db + 1
    print("  " + ertek + ":", db)

print()
print("Prioritás: szabály szerint -> MI szerint")
for ertek in ["kritikus", "magas", "közepes", "alacsony", "nem releváns"]:
    szabaly_db = 0
    mi_db = 0
    for tetel in tetelek:
        if szabaly_prioritas(tetel) == ertek:
            szabaly_db = szabaly_db + 1
        if tetel.get("mi_prioritas") == ertek:
            mi_db = mi_db + 1
    print("  " + ertek + ":", szabaly_db, "->", mi_db)

print()
print("Elkészült: eredmeny_" + NEV + ".csv")