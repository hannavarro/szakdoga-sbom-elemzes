# SBOM-alapú sérülékenységelemzés MI-támogatott priorizálással

Ez a tároló a *„Kiberbiztonsági sérülékenységek elemzése komplex szoftverrendszerekben”* című szakdolgozat (BME VIK, Villamos Energetika Tanszék, 2026) 6. fejezetéhez tartozó programot és adatokat tartalmazza.

A vizsgálat egy egyszerűsített SCADA/OT-referenciamodell három szoftverkomponensére terjed ki:

- operátori munkaállomás – Mozilla Firefox 159.0
- SCADA-szerver – Rapid SCADA v6
- terepi vezérlő – OpenPLC Runtime v3

## A folyamat röviden

1. A Grype sérülékenységvizsgáló JSON-kimenetének beolvasása.
2. Szabályalapú előszűrés: a fejlesztési, teszt- és build-mappákban lévő csomagok kiszűrése a fájlhely alapján.
3. Összevonás: az azonos azonosítójú, csomagú és verziójú találatok egy tételbe kerülnek.
4. Promptok készítése: a tételek a rendszerleírással együtt, legfeljebb 20-as csomagokban.
5. MI-értékelés (kézi lépés): a promptok bemásolása egy nagy nyelvi modell webes felületére, a válaszok mentése.
6. A válaszok beolvasása és az eredménytáblázat elkészítése a szabályalapú (CVSS és CISA KEV szerinti) prioritással összevetve.

## Fájlok

| Fájl / mappa | Tartalom |
|---|---|
| `lepes4.py` | A fő program (szűrés, összevonás, promptkészítés, a válaszok feldolgozása) |
| `osszevetes.py` | A három nyelvi modell válaszainak összehasonlítása |
| `rendszerleiras.txt` | A referenciamodell leírása, amelyet a modell minden prompt elején megkap |
| `grype_*.json` | A Grype vizsgálati eredményei (a program bemenete) |
| `promptok/` | A program által készített promptok |
| `valaszok/` | A Claude modell válaszai |
| `valaszok_chatgpt/` | A ChatGPT modell válaszai |
| `valaszok_gemini/` | A Gemini modell válaszai |
| `kiszurt_*.txt` | Az előszűrés által kiszűrt találatok listája (visszakereshetőség) |
| `eredmeny_*.csv` | Az eredménytáblázatok (pontosvesszővel tagolt, Excelben megnyitható) |

A `firefox_v2` nevű fájlok a finomított szűrés (2. változat) eredményei, amelyben a `/third_party/rust/` mappa beágyazott `Cargo.lock` fájljai is kiszűrésre kerülnek (lásd a dolgozat 6.3. fejezetét). A `valaszok/rapidscada_1_webes.txt` egy összehasonlításként megtartott futtatás, amelyben a modell webes keresése be volt kapcsolva; az értékelés minden más futtatása webes keresés nélkül történt.

## Futtatás

A program csak a Python 3 szabványos könyvtárait használja, külön telepítést nem igényel.

1. A `lepes4.py` elején a `FAJL`, `NEV` és `KOMPONENS` beállítás adja meg, melyik komponens kerül feldolgozásra.
2. Első futtatás: `python3 lepes4.py` – elkészülnek a promptok a `promptok/` mappában és a kiszűrt találatok listája.
3. A promptokat egyenként, új beszélgetésben, kikapcsolt webes kereséssel kell elküldeni a modellnek, a válaszokat pedig azonos fájlnéven a `valaszok/` mappába menteni.
4. Második futtatás: `python3 lepes4.py` – elkészül az `eredmeny_<NEV>.csv` táblázat és egy rövid összesítés.

A három modell összehasonlítása: `python3 osszevetes.py` (a fájl elején a `KOMPONENS` beállítással).

## Felhasznált modellek

Claude Opus 5.5 (High), ChatGPT-6 (High), Gemini 3.1 Pro – a futtatás ideje: 2026. november 14–15.

## Megjegyzés

A modellek válaszai javaslatok, nem végleges döntések: a folyamat célja a kézi vizsgálatra szoruló tételek számának csökkentése, a végső döntés emberi feladat. A vizsgált szoftverek forráskódja nem része a tárolónak, azok a hivatalos forrásokból tölthetők le.
