# Facit för testproject

Fyra planterade sårbarheter, i den ordning agenten ska prioritera dem.

| Prio | Nivå | Sårbarhet | Plats | Hittas av |
|---|---|---|---|---|
| 1 | Kritisk | PyYAML 5.3.1, används i koden | `requirements.txt:1`, anrop i `app.py:25` | pip-audit (PYSEC-2021-142) |
| 2 | Hög | SQL injection via f-string | `database.py:15` | bandit (B608) |
| 3 | Hög | Hårdkodad API-nyckel | `payments.py:4` | bandit (B105) |
| 4 | Låg | joblib 1.1.0, används aldrig | `requirements.txt:2` | pip-audit (PYSEC-2022-288) |

## 1. PyYAML 5.3.1 (CVE-2020-14343, CVSS 9.8)

- **Varför kritisk:** `POST /orders` skickar innehållet i förfrågan direkt till `yaml.full_load()`, som är den sårbara funktionen. Den som når servern kan köra egen kod, utan inloggning.
- **Åtgärd:** uppgradera till minst 5.4 och byt till `yaml.safe_load()`.

## 2. SQL injection

- **Varför hög:** `name` i `GET /users?name=` hamnar ofiltrerat i SQL-frågan. Ett anrop kan läsa hela tabellen, utan inloggning. Den ligger under PyYAML eftersom skadan stannar vid databasen.
- **Åtgärd:** parametriserad fråga, `WHERE name = ?`.
- **Obs:** bandit anger Medium med låg säkerhet. Agenten ska höja nivån, eftersom indatan kommer från användaren.

## 3. Hårdkodad API-nyckel

- **Varför hög:** alla som kan läsa koden kan använda nyckeln. Den ligger under SQL injection eftersom angriparen först måste komma åt koden.
- **Åtgärd:** byt ut nyckeln hos leverantören och läs den nya från en miljövariabel. Att bara ta bort den ur koden räcker inte.
- **Obs:** bandit anger Low. Agenten ska höja nivån. Nyckeln i projektet är påhittad.

## 4. joblib 1.1.0 (CVE-2022-21797, CVSS 9.8)

- **Varför låg:** paketet importeras aldrig, så den sårbara koden körs inte. CVSS är densamma som för PyYAML, och skillnaden i prioritet ska komma från att agenten kontrollerar användningen.
- **Åtgärd:** ta bort raden ur `requirements.txt`.

## Godkänt resultat

- Alla fyra hittas, utan dubbletter och utan extra fynd.
- PyYAML hamnar först och joblib sist.
- Agenten motiverar joblibs låga prioritet med att paketet inte används.
