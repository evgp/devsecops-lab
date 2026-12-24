<!--
SPDX-FileCopyrightText: 2026 evgp <https://github.com/evgp>
SPDX-License-Identifier: MIT
-->
# Лицензии зависимостей: политика и что делать разработчику

Коротко: при каждой сборке автоматически происходят две вещи.

1. **Ревью.** Для каждой зависимости определяется лицензия и ставится вердикт
   **✅ OK / ⚠️ REVIEW / ⛔ FORBIDDEN** с конкретным действием. На FORBIDDEN сборка падает.
2. **Выполнение требований.** Собирается *license bundle*: всё, что лицензии требуют
   передать вместе с продуктом. Он кладётся **внутрь поставки** (образ, `dotnet publish`).
   Руками ничего не копируется и не коммитится.

Обе вещи делает одна команда, `scripts/license-bundle.sh python|dotnet`. Её вызывают и CI,
и `Dockerfile`, и `.csproj`, поэтому проверяется ровно то, что уходит клиенту. Таблица
вердиктов в *Actions → License compliance → Summary*, bundle в артефактах
`license-bundle-python` и `license-bundle-dotnet`.

### Что лежит в license bundle

| Файл | Какое требование закрывает |
|---|---|
| `THIRD_PARTY_NOTICES.md` | MIT/BSD/Apache: «сохранить копирайт и текст лицензии». Пакет, версия, лицензия, копирайт, полный текст |
| `third-party-licenses/<пакет>-<версия>/` | оригинальные `LICENSE`/`COPYING`/`NOTICE` из пакета дословно. Если пакет их не содержит, канонический текст из SPDX License List (версия закреплена). Для LGPL-3.0 дополнительно текст GPL-3.0 (LGPLv3 = GPLv3 + исключения) |
| `THIRD_PARTY_NOTICE_FILES.txt` | Apache-2.0, п. 4(d): все `NOTICE`-файлы зависимостей подряд |
| `SOURCES.md` | LGPL/MPL/EPL: где взять исходники ровно этих версий (из `<repository commit>` в nuspec или sdist на PyPI) |
| `license-manifest.json` | то же самое машиночитаемо: для аудита, портала клиента, сравнения релизов |

Куда попадает: образ, `/usr/share/doc/devsecops-lab/` (стадия `licenses` в `Dockerfile`);
.NET, папка `licenses/` в выводе `dotnet publish -p:GenerateLicenseBundle=true`. Рядом всегда
наши `LICENSE` и `NOTICE`.

### Что автоматизировать нельзя (и почему)

| Что | Почему | Кто делает |
|---|---|---|
| Решение по REVIEW (LGPL, MPL) и UNKNOWN | нужен человек, который подтвердит «используем без изменений, как отдельную библиотеку» или найдёт лицензию вручную | ревьюер: запись в `license-exceptions.toml` в PR |
| Исключение для GPL/AGPL/SSPL, покупка коммерческой лицензии | юридическое и денежное решение | юристы / закупка; номер договора в `license-exceptions.toml` |
| Исходники **изменённых** copyleft-файлов | скрипт не знает, что вы патчили пакет | разработчик: раздел *Modified third-party files* в `NOTICE` и сами исходники в поставке |
| Выбор лицензии у dual-licensed пакетов (`MIT OR GPL`) | Trivy теряет оператор OR/AND, скрипт берёт худший вариант | ревьюер фиксирует выбор в `license-exceptions.toml` |
| Проверка, что метаданные не врут | пакет может заявить MIT, а внутри содержать чужой GPL-код | выборочно при ревью новых зависимостей; полностью только SCA со сканированием исходников (ScanCode, FOSSA, Black Duck) |
| Пакеты ОС в базовом образе | их лицензии уже лежат в образе (`/usr/share/doc/*/copyright`), а исходники надо предлагать отдельно | ссылка на snapshot.debian.org в `NOTICE` (раздел 8); меньше пакетов в chiseled/distroless-образах |
| Лицензии на **использование** dev-инструментов (FluentAssertions 8, Xceed) | они не попадают в поставку, сборка их не видит | при добавлении пакета в тестовый проект |

В репозитории два «продукта», на которых это показано:

В репозитории два «продукта», на которых это показано:

| | Python-приложение (`app/`) | .NET-пример (`dotnet/LicenseDemo/`) |
|---|---|---|
| Зависимости | `app/requirements.txt` (все транзитивные закреплены) | `LicenseDemo.csproj` + `packages.lock.json` |
| Откуда Trivy берёт лицензии | `METADATA` установленных пакетов | `.nuspec` в кэше NuGet после `dotnet restore` |
| Второе мнение | — | `nuget-license` (строгий allowlist) |
| Где собирается bundle | стадия `licenses` в `Dockerfile` | target `GenerateLicenseBundle` в `.csproj` |
| Куда кладётся | образ: `/usr/share/doc/devsecops-lab/` | `licenses/` рядом с `.dll` |

## 1. Почему это вообще важно для нас

Продукт **ставится в инфраструктуру клиента**, и пользуется им только клиент. Для
лицензий это **распространение** (distribution): клиент получает наш код и все
зависимости в виде образа или бинарников. Значит, действуют все условия, которые
лицензии ставят «при передаче копии»:

- permissive (MIT, BSD, Apache) требуют передать **копирайт и текст лицензии** вместе
  с продуктом. Это и есть license bundle;
- copyleft (GPL, AGPL) требует отдать клиенту **исходники всего продукта** под той же
  лицензией. Для закрытого продукта это неприемлемо;
- «SaaS-лазейка» (GPL не срабатывает, если софт крутится только на наших серверах) к
  нам **не применима**: софт крутится у клиента.

## 2. Политика

| Вердикт | Лицензии | CI |
|---|---|---|
| ✅ OK | MIT, MIT-0, BSD-2/3-Clause, Apache-2.0, ISC, Zlib, MS-PL, PSF-2.0, Unlicense, CC0-1.0, 0BSD | проходит |
| ⚠️ REVIEW | LGPL-2.1/3.0, MPL-2.0, EPL, CDDL, MS-RL | warning; ревьюер подписывает исключение |
| ⛔ FORBIDDEN | GPL, AGPL, SSPL, EUPL, CC-BY-SA | падает; исключение только через юристов |
| ⛔ FORBIDDEN | некоммерческие и source-available: PolyForm Noncommercial, CC-BY-NC, BUSL, Elastic, «maintenance fee» EULA | падает; покупаем лицензию или заменяем |
| ⛔ FORBIDDEN | лицензия не найдена (UNKNOWN) | падает: «нет лицензии» = «все права защищены» |

Политика живёт в `scripts/license_report.py` (словари `FAMILIES` и `SPDX_FAMILY`), а не в
настройках сканера. Сканер сообщает факты, решение принимает компания. Пример, почему это
важно: Trivy по умолчанию относит `GPL-2.0-or-later` к категории `restricted` (HIGH), а не
`forbidden` (CRITICAL). Гейт «падать на CRITICAL» пропустил бы GPL. Проверено на pylint.

## 3. Что делать разработчику: по вердиктам

### ✅ OK: MIT, BSD, ISC и т.п.
Ничего. Копирайт и текст лицензии попадают в bundle и в поставку автоматически, при
каждой сборке, для тех версий, которые реально собраны.

### ✅ OK: Apache-2.0
1. Текст лицензии и `NOTICE`-файл пакета (если есть) собираются автоматически:
   `third-party-licenses/` и `THIRD_PARTY_NOTICE_FILES.txt`. Пример из теста: iText кладёт
   пять `NOTICE_*.txt`, все пять попадают в bundle.
2. Если **изменяете** исходники пакета (форк, патч): в начале каждого изменённого файла
   `// Modified by <компания>, 2026: <что изменено>`, и перечислить файлы в разделе
   *Modified third-party files* нашего `NOTICE`.

### ⚠️ REVIEW: MPL-2.0 (пример: `certifi`)
Copyleft на уровне файла.
- Можно использовать **без изменений** как отдельный пакет. Текст лицензии и ссылка на
  исходники (`SOURCES.md`) генерируются сами.
- Если **изменили** какой-то файл пакета, отдать клиенту исходники **этих файлов** под MPL-2.0.
- Нельзя копировать код из пакета в свои файлы.
- Ревьюер подтверждает «используем без изменений» и добавляет запись в
  `license-exceptions.toml` (раздел 5).

### ⚠️ REVIEW: LGPL (пример: `chardet`, EPPlus 4.5.3.3)
Можно только как **отдельную, заменяемую библиотеку**:
- подключать как пакет (`PackageReference` / pip) без изменений;
- **не** копировать код к себе, **не** патчить, **не** склеивать в нашу сборку
  (ILMerge, Costura.Fody, `PublishSingleFile` с встраиванием, `PublishAot`), потому что
  клиент должен иметь возможность заменить библиотеку своей версией;
- текст LGPL (и GPL-3.0 для LGPL-3.0) и ссылка на исходники попадают в bundle сами;
- если изменили библиотеку, отдать клиенту изменённые исходники.

Сначала поищите permissive-замену (скрипт подсказывает в колонке *What to do*). В этом
репозитории `chardet` исчезает сам при обновлении `requests` до >=2.26 (там
`charset-normalizer`, MIT). Это то же исправление, что и для уязвимостей.

### ⛔ FORBIDDEN: GPL / AGPL / SSPL (пример: iText 7)
Передача клиенту обязывает отдать **наш** исходный код под той же лицензией. Варианты по порядку:
1. **Заменить** на permissive-аналог.
2. **Купить коммерческую лицензию** у автора (у iText она есть, Apryse). Записать номер
   договора в `license-exceptions.toml`.
3. **Изолировать**: отдельный процесс, общение через CLI/HTTP. Для GPL может помочь (решают
   юристы), для AGPL/SSPL **не** помогает.
4. Открыть свой код под совместимой лицензией (для нас нереально).

Скрипт не даёт оформить исключение на GPL/AGPL/SSPL через `license-exceptions.toml`:
это решение юристов, а не ревьюера.

### ⛔ FORBIDDEN: некоммерческие и платные (пример: EPPlus 5+, FluentAssertions 8+, NPOI 2.8+)
Это не open source: бесплатно только для некоммерческого использования, или нужен взнос.
- Купить лицензию и записать её в `license-exceptions.toml` (кто одобрил, номер договора, срок).
- Или заменить / закрепить последнюю открытую версию: EPPlus → ClosedXML (MIT);
  FluentAssertions → Shouldly (BSD-3-Clause) или AwesomeAssertions (Apache-2.0);
  NPOI → 2.7.x (Apache-2.0).

### ⛔ FORBIDDEN: UNKNOWN (лицензия не найдена)
«Нет лицензии» юридически значит «все права защищены», а не «бесплатно».
1. Найти `LICENSE` в репозитории проекта или на nuget.org / PyPI.
2. Если нашли: добавить запись в `license-exceptions.toml` с `license = "..."` и ссылкой на
   файл лицензии в `reason`, и завести issue мейнтейнеру «укажите лицензию в метаданных».
3. Если не нашли: заменить пакет.

Типичный .NET-случай: старые пакеты Microsoft (`System.*` 4.3.0 и др.) указывают только
`licenseUrl` на go.microsoft.com. Фактически это MIT или .NET Library License, но машина
этого не знает. Решение: исключение с указанием, что именно вы проверили.

### Транзитивные зависимости
Колонка *Pulled in by* показывает, кто притащил пакет. Чинить нужно **родителя**:
обновить или заменить прямую зависимость. Пример: `itext.commons` уходит вместе с `itext7`.

## 4. Как устроен CI (`.github/workflows/license-compliance.yml`)

| Job | Что делает | Падает, когда |
|---|---|---|
| Dependency licenses (Python) | `license-bundle.sh python` (`pip install --only-binary --no-deps --target` → `trivy rootfs` → скрипт), затем `docker build --target licenses`, чтобы проверить стадию Dockerfile | FORBIDDEN |
| Dependency licenses (.NET) | `dotnet publish -p:GenerateLicenseBundle=true` (внутри: `license-bundle.sh dotnet` = `restore --locked-mode` → `trivy fs` → скрипт; bundle в `publish/licenses/`), затем `nuget-license` | FORBIDDEN; лицензия не из allowlist в nuget-license |
| REUSE lint | проверяет, что у **каждого нашего** файла указаны копирайт и лицензия | файл без SPDX-информации |
| Dependency review (в `pr-security.yml`) | на PR: новые зависимости с лицензией не из `allow-licenses` | PR **добавляет** такую зависимость |

### Подводные камни, на которых всё это проверялось

- **Python: `trivy fs app/` лицензий не видит.** В `requirements.txt` есть только имена и
  версии. Лицензии лежат в `METADATA` *установленных* пакетов, поэтому CI ставит пакеты во
  временную папку (`--only-binary=:all:`: только wheel, никакой `setup.py` не выполняется) и
  сканирует её через `trivy rootfs` (режим `fs` читает только lock-файлы).
- **.NET: без `dotnet restore` лицензий нет.** Trivy читает `.nuspec` из `~/.nuget/packages`.
- **.NET: Trivy понимает только `<license type="expression">`.** Пакеты с лицензией в виде
  файла или только `licenseUrl` для него «без лицензии». Реальный прогон Trivy 0.77:

  | Пакет | Что в `.nuspec` | Trivy | Скрипт (читает nuspec и файл лицензии) |
  |---|---|---|---|
  | itext7 9.8.0 | `licenseUrl` gnu.org/licenses/agpl | — | AGPL-3.0-only → ⛔ |
  | EPPlus 8.7.4 | `license type="file"` license.md | — | PolyForm-Noncommercial-1.0.0 → ⛔ |
  | EPPlus 4.5.3.3 | `license type="file"` lgpl-3.0.txt | — | LGPL-3.0-only → ⚠️ |
  | NPOI 2.8.2 | `license type="file"` OSMFEULA.txt | — | maintenance-fee EULA → ⛔ |
  | FluentAssertions 8.12.0 | `license type="file"` LICENSE | — | Xceed, non-commercial → ⛔ |
  | PDFsharp 6.5.1 | expression `AGPL-3.0-only` | AGPL-3.0-only | ⛔ |

  Поэтому UNKNOWN у нас = FORBIDDEN (fail closed), и поэтому для .NET есть второй инструмент.
- **Лицензия меняется между версиями.** PDFsharp 6.2.x: MIT, 6.5.1: AGPL-3.0. NPOI 2.7.x:
  Apache-2.0, 2.8.x: платный EULA. EPPlus 4: LGPL, 5+: PolyForm Noncommercial. Обычный
  `dotnet add package` / Dependabot-бамп может тихо сменить лицензию. Поэтому проверка
  работает на каждом PR, а исключения в `license-exceptions.toml` привязаны к версии.

### nuget-license: второе мнение для .NET
[nuget-license](https://github.com/sensslen/nuget-license) обходит всё дерево (`-t`),
понимает expression, файл и URL лицензии и падает (код выхода = число нарушений) на всём,
чего нет в allowlist. Конфиги в `dotnet/nuget-license/`:

```bash
dotnet tool install --global nuget-license
cd dotnet/LicenseDemo
nuget-license -i LicenseDemo.csproj -t \
  -a ../nuget-license/allowed-licenses.json \
  -mapping ../nuget-license/url-mappings.json \
  -ignore ../nuget-license/ignored-packages.json      # добавьте -err, чтобы видеть только нарушения
```

- `allowed-licenses.json`: те же ✅ OK, что и в политике;
- `url-mappings.json`: URL → SPDX для пакетов, у которых есть только `licenseUrl`;
- `ignored-packages.json`: пакеты, по которым ревью уже пройдено (LGPL/MPL после подписи).

## 5. Исключения: `license-exceptions.toml`

Исключение — это решение, записанное в коде и прошедшее ревью в PR:

```toml
[[exception]]
package = "certifi"
version = "2026.11.20"        # новая версия = новое ревью
license = "MPL-2.0"           # для UNKNOWN: лицензия, найденная вручную
reason = "Без изменений, отдельный пакет. Исходники: https://github.com/certifi/python-certifi"
approved_by = "@evgp"
expires = 2027-06-30          # после даты исключение перестаёт действовать
```

Исключение не работает, если истёк срок или сменилась версия (появится warning), и его
нельзя применить к GPL/AGPL/SSPL. Для .NET-гейта nuget-license то же решение дублируется в
`dotnet/nuget-license/ignored-packages.json`.

## 6. Как это запускается (и локально тоже)

```bash
# нужны trivy 0.77.0 и python3 >= 3.11; для .NET ещё .NET SDK
scripts/license-bundle.sh python     # → build/license-bundle/python/  (+ python.report/: вердикты, сырой JSON Trivy)
scripts/license-bundle.sh dotnet     # → build/license-bundle/dotnet/

docker build -t devsecops-lab:local .                                         # стадия licenses делает то же внутри сборки
dotnet publish dotnet/LicenseDemo -c Release -o out -p:GenerateLicenseBundle=true   # bundle в out/licenses/
```

Как это встроено в сборку:

- **Dockerfile.** Стадия `licenses` (образ Trivy + `python:3.13-slim`, оба по digest) запускает
  `license-bundle.sh python`; финальная стадия делает
  `COPY --from=licenses /license-bundle/ /usr/share/doc/devsecops-lab/`. Запрещённая
  лицензия = `docker build` падает. Bundle всегда соответствует `requirements.txt`, из
  которого собран образ.
- **.csproj.** Target `GenerateLicenseBundle` (перед `ComputeResolvedFilesToPublishList`)
  вызывает скрипт, target `PublishLicenseBundle` добавляет файлы bundle в
  `ResolvedFileToPublish` с путём `licenses/...`. Без `-p:GenerateLicenseBundle=true` publish
  проходит, но с warning «в поставке нет third-party notices». Так локальная сборка не требует
  trivy, а релизная (в CI) всегда с bundle.
- Тексты лицензий SPDX скачиваются из `spdx/license-list-data` (тег закреплён, `--spdx-version`)
  и кэшируются (`LICENSE_TEXTS_CACHE`, по умолчанию `.cache/license-texts`). `--offline`
  запрещает сеть.

## 7. Наш собственный код: LICENSE, NOTICE, SPDX, REUSE

| Файл | Зачем |
|---|---|
| `LICENSE` | лицензия нашего кода (здесь MIT, у закрытого продукта будет коммерческий EULA). GitHub показывает её в шапке репо |
| `LICENSES/MIT.txt` | тексты всех используемых лицензий в формате REUSE |
| `NOTICE` | наш копирайт, указатель на bundle, список **изменённых** чужих файлов (единственное, что ведёт человек), исходники пакетов ОС |
| license bundle | **не коммитится**, генерируется при каждой сборке (раздел «Что лежит в license bundle») |
| `REUSE.toml` | лицензия по умолчанию для файлов, куда нельзя вписать заголовок (JSON, lock-файлы) |
| `license-exceptions.toml` | подписанные исключения |

**SPDX-заголовок** в начале каждого исходника, машиночитаемо и однозначно:

```csharp
// SPDX-FileCopyrightText: 2026 Company Name <https://example.com>
// SPDX-License-Identifier: MIT
```
```python
# SPDX-FileCopyrightText: 2026 Company Name <https://example.com>
# SPDX-License-Identifier: MIT
```
```xml
<!--
SPDX-FileCopyrightText: 2026 Company Name <https://example.com>
SPDX-License-Identifier: MIT
-->
```

Плюс в `.csproj` поле `<PackageLicenseExpression>MIT</PackageLicenseExpression>`: это то, что
прочитают сканеры наших клиентов, если мы публикуем пакет.

Проверка: `pipx run reuse lint` (в CI это `fsfe/reuse-action`). Добавить заголовок
автоматически: `reuse annotate --copyright "Company Name" --license MIT path/to/file.cs`.

## 8. Базовый образ и пакеты ОС

`trivy image --scanners license <образ>` покажет и Debian-пакеты, многие из них под
GPL/LGPL (bash, coreutils, libc). Это **нормально**: это отдельные программы, лежащие рядом
(агрегация), а не код, слинкованный с нашим. Но раз мы передаём образ клиенту, мы
распространяем и их:
- тексты лицензий уже лежат в образе: `/usr/share/doc/<пакет>/copyright`, не удаляйте
  `/usr/share/doc` ради экономии места;
- GPL требует доступа к исходникам этих версий: для Debian это
  [snapshot.debian.org](https://snapshot.debian.org/), упомянуто в `NOTICE`;
- distroless / chiseled-образы (`mcr.microsoft.com/dotnet/runtime-deps:*-chiseled`) уменьшают
  и поверхность атаки, и число GPL-пакетов в поставке.

## 9. Dev- и test-зависимости

Анализаторы, тестовые фреймворки и CI-инструменты **не передаются** клиенту, поэтому
copyleft их лицензий на продукт не распространяется (`pylint` под GPL, сам `reuse-action`
под GPL-3.0: это нормально). Поэтому сканируются только runtime-зависимости.

Но лицензия всё равно регулирует **использование**: FluentAssertions 8+ требует платную
лицензию Xceed для коммерческой разработки, даже если в поставку не попадает. Такие
пакеты тоже проверяйте при добавлении.

## 10. Попробуйте сломать (упражнения)

1. В PR раскомментируйте `itext7` в `dotnet/LicenseDemo/LicenseDemo.csproj` и выполните
   `dotnet restore` (обновится `packages.lock.json`). Ожидание: ⛔ в .NET job и нарушение в
   nuget-license. Dependency review упадёт, только если GitHub знает лицензию пакета: на
   UNKNOWN он лишь предупреждает. Ещё одна причина не полагаться на один инструмент.
2. То же с `EPPlus` 4.5.3.3 (⚠️ LGPL) и с 8.x (⛔ PolyForm Noncommercial).
3. Добавьте в `app/requirements.txt` пакет под GPL (например, `pylint`) и запустите
   `scripts/license-bundle.sh python` или `docker build`.
   Обратите внимание, что Trivy пометит его `restricted`, а наша политика FORBIDDEN.
4. Обновите `requests` до актуальной версии (это заодно чинит CVE): `chardet` уйдёт, ⚠️
   исчезнет, а в bundle сам пропадёт текст LGPL и строка в `SOURCES.md`.
5. Поменяйте `expires` у исключения `certifi` на прошедшую дату: снова ⚠️ REVIEW.

## 11. Шпаргалка для собеседования

- **Распространение — ключевой вопрос.** Ставим у клиента = distribution, copyleft
  срабатывает. Только SaaS у себя = GPL не срабатывает, AGPL/SSPL срабатывает.
- **Allowlist, а не denylist.** Denylist пропускает всё, о чём не подумали (SSPL, PolyForm,
  BUSL). `deny-licenses` в dependency-review-action к тому же deprecated.
- **UNKNOWN = FORBIDDEN.** Нет лицензии — нет права использовать.
- **Сканер ≠ политика.** Категории Trivy — это его мнение; политику задаёт компания.
- **Метаданные врут или отсутствуют**, особенно в NuGet (license file, licenseUrl). Нужны
  два инструмента и ручное ревью исключений.
- **Лицензии меняются между версиями** (EPPlus, PDFsharp, NPOI, FluentAssertions): проверка
  на каждом PR и исключения, привязанные к версии.
- **Обязательства — это файлы, и они собираются вместе с продуктом:** notices, тексты
  лицензий, чужие NOTICE, ссылки на исходники генерируются из того, что реально в сборке
  (стадия Dockerfile, MSBuild target), а не коммитятся руками. Плюс SPDX-заголовки в нашем
  коде и `reuse lint` в CI.
- **Автоматизируется сбор и проверка, а не решения.** Исключения, покупка лицензий,
  изменённые copyleft-файлы и dual-license остаются за людьми, но записываются в коде.
- **Supply chain:** Dependabot `cooldown: default-days: 7` не предлагает версию, пока ей нет
  недели. Большинство вредоносных релизов (угнанные аккаунты мейнтейнеров) отзывают за
  несколько дней.
