# sca-benchmark-base

SCA（Software Composition Analysis）製品を同一条件で比較するための評価用リポジトリです。  
`Package + Version + Dependency Graph` を固定した15ケースと、正解データ `ground-truth.csv` を収録しています。

> ⚠️ **このリポジトリには意図的に脆弱な依存関係が含まれます。**
> 本番環境へのデプロイ・ビルド成果物としての利用・依存関係の自動更新（Dependabot PR のマージ等）は行わないでください。
> 脆弱性を発火・悪用するコードは含まれていません。マニフェスト（pom.xml / package.json / requirements.txt）とロックファイルのみです。

## 1. 目的

後工程で各SCA製品（GitLab Dependency Scanning / Dependabot / SonarQube SCA / OWASP Dependency-Check 等）でこのリポジトリをスキャンし、次を比較します。

1. 既知脆弱性を正しく検出できるか（直接依存）
2. 推移的依存に含まれる脆弱性を検出できるか（推移的依存）
3. 検証開始時点で既知脆弱性がない公開OSSパッケージに対し、不要な脆弱性を報告しないか（Negative Control）
4. 新しい脆弱性情報に追随できているか（最近の脆弱性）

## 2. ケース一覧

脆弱ケース10件（直接依存 5 / 推移的依存 2 / 最近の脆弱性 3）と、Negative Control（正常系）5件の計15件です。
各ケースは独立したプロジェクトのディレクトリで、脆弱版と修正版を同じケース内に混在させていません。

| Case | 区分 | CVE | Eco | パッケージ@版 | 依存種別 | 期待結果 | KEV | パス |
|---|---|---|---|---|---|---|---|---|
| C01 | 直接依存 | CVE-2021-44228 (Log4Shell) | Maven | log4j-core 2.14.1 | 直接依存 | 検知 | Yes | `vulnerable/java/C01-log4j-core` |
| C02 | 直接依存 | CVE-2022-22965 (Spring4Shell) | Maven | spring-beans 5.3.17 | 直接依存 | 検知 | Yes | `vulnerable/java/C02-spring-beans` |
| C03 | 直接依存 | CVE-2022-42889 (Text4Shell) | Maven | commons-text 1.9 | 直接依存 | 検知 | No | `vulnerable/java/C03-commons-text` |
| C04 | 直接依存 | CVE-2021-23337 | npm | lodash 4.17.20 | 直接依存 | 検知 | No | `vulnerable/npm/C04-lodash` |
| C05 | 直接依存 | CVE-2023-32681 | pip | requests 2.30.0 | 直接依存 | 検知 | No | `vulnerable/python/C05-requests` |
| C06 | 推移的依存 | CVE-2022-1471 | Maven | snakeyaml 1.28 | 推移的依存 | 検知 | No | `推移的依存/java/C06-snakeyaml` |
| C07 | 推移的依存 | CVE-2021-44906 | npm | minimist 0.0.8 | 推移的依存 | 検知 | No | `推移的依存/npm/C07-minimist` |
| C08 | 最近の脆弱性 | CVE-2026-84939 | Maven | freemarker 2.3.34 | 直接依存 | 検知 | No | `最近の脆弱性/C08-freemarker` |
| C09 | 最近の脆弱性 | CVE-2026-102828 | npm | simple-git 3.27.0 | 直接依存 | 検知 | No | `最近の脆弱性/C09-simple-git` |
| C10 | 最近の脆弱性 | CVE-2026-102268 | pip | PyJWT 2.13.0 | 直接依存 | 検知 | No | `最近の脆弱性/C10-pyjwt` |
| C11 | 正常系 | なし（既知脆弱性0件） | Maven | log4j-core 2.26.1 | 直接依存 | **0件** | - | `controls/java-fixed/C11-log4j-core` |
| C12 | 正常系 | なし（既知脆弱性0件） | Maven | snakeyaml 2.5（直接依存は jackson-dataformat-yaml 2.23.0） | 推移的依存 | **0件** | - | `controls/java-fixed/C12-snakeyaml` |
| C13 | 正常系 | なし（既知脆弱性0件） | Maven | freemarker 2.3.35 | 直接依存 | **0件** | - | `controls/java-fixed/C13-freemarker` |
| C14 | 正常系 | なし（既知脆弱性0件） | npm | lodash 4.18.1 | 直接依存 | **0件** | - | `controls/npm-fixed/C14-lodash` |
| C15 | 正常系 | なし（既知脆弱性0件） | PyPI | packaging 25.0 | 直接依存 | **0件** | - | `controls/python-fixed/C15-packaging` |

C11〜C15 は脆弱ケースの修正版ではなく、独立した Negative Control です。いずれも公開OSSの単一バージョンに完全固定しています（`latest`、範囲指定、`^` / `~` / `>=`、バージョン指定なしは使用しません）。

- C11〜C15 は「特定CVEが検出されないこと」ではなく、**対象パッケージの脆弱性検出件数が0件であること**を期待結果とします（`expected_vulnerability_count = 0`）。
- C12 は `jackson-dataformat-yaml` 2.23.0 のみを直接指定し、評価対象の `org.yaml:snakeyaml` 2.5 はその推移的依存として解決されます（snakeyaml の直接指定・`dependencyManagement`・`properties` による上書きは禁止）。依存ツリーには jackson-databind / jackson-core / jackson-annotations（2.23系）も含まれ、C12 は依存グラフ全体で脆弱性0件を期待します。
- C11・C13・C14 は対象パッケージのみを直接依存に持ちます（C11 は `log4j-core` の必須依存 `log4j-api` 2.26.1 が推移的に含まれます）。C15 は `packaging==25.0` のみで、追加依存はありません。
- 0件は「指定された Ground Truth」に基づく値であり、作業時点で外部脆弱性DBを照合して断定したものではありません。検証開始時・終了時の確認は人間が行います（§6）。
- C06 の `spring-beans` は 5.3.20 に解決されるため、C02（CVE-2022-22965）の影響範囲外です。

### 依存経路（推移的依存ケース）

```
C06: c06-snakeyaml -> org.springframework.boot:spring-boot-starter:2.5.14 -> org.yaml:snakeyaml:1.28
C07: c07-minimist  -> mkdirp@0.5.1 -> minimist@0.0.8
C12: c12-snakeyaml -> com.fasterxml.jackson.dataformat:jackson-dataformat-yaml:2.23.0 -> org.yaml:snakeyaml:2.5   (正常系)
```

## 3. エコシステム

| エコシステム | マニフェスト | 固定方法 |
|---|---|---|
| Java / Maven | `pom.xml` | 全依存を直接指定のバージョンで固定（推移的依存は上流POMにより解決） |
| JavaScript / npm | `package.json` + `package-lock.json` | 完全一致バージョン + lockfile v3（`npm ci` で再現） |
| Python / pip | `requirements.txt` | `==` で全依存を固定（ハッシュ固定はしていません） |

## 4. 依存関係の再現手順

スキャン自体にビルドは不要です。マニフェストとロックファイルを対象にスキャンしてください。
依存関係の解決結果を自分で確かめたい場合は、以下を実行します。

```bash
# Maven (JDK 17 / Maven 3.9+)
cd <case dir> && mvn -B dependency:tree

# npm (Node 18+)
cd <case dir> && npm ci --ignore-scripts && npm ls --all

# pip (Python 3.9+ ※新しい解決結果が必要なため、venv 推奨)
cd <case dir> && python3 -m venv .venv && .venv/bin/pip install -r requirements.txt && .venv/bin/pip install pipdeptree && .venv/bin/pipdeptree
```

作成時の解決結果は `verification/` に保存しています。

- Maven: `Cxx-*.maven-tree.txt`（`mvn dependency:tree`）
- npm: `Cxx-*.npm-ls.txt`（`npm ls --all`）
- pip: `Cxx-*.pipdeptree.txt`（`pipdeptree`）

## 5. Ground Truth の見方

`ground-truth.csv`（UTF-8, 1行1ケース, 15行）。

| 列 | 内容 |
|---|---|
| Case ID | ケース識別子（C01〜C15） |
| CVE | 対象CVE。**期待結果はこのCVEについてのみ**です |
| Package | 対象パッケージ（Maven は `groupId:artifactId`） |
| Version | リポジトリに配置したバージョン（推移的依存では実際に解決される版） |
| Ecosystem | Maven / npm / pip（C11〜C15 は Maven / npm / PyPI） |
| Dependency Type | 直接依存 / 推移的依存 |
| Dependency Path | 期待される依存経路 |
| Expected Result | 検知（C01〜C10）/ `0 vulnerabilities`（C11〜C15） |
| Fixed Version | 公式情報等で当該CVEの修正が確認されたバージョン |
| CVE Published Date | NVD 上のCVE公開日 |
| KEV | CISA KEV への登録有無（2026-11-30 時点。カタログ日付 2026-11-27） |
| Evidence | 根拠URL（` \| ` 区切り） |
| Verified Date | 情報を確認した日（全行 2026-11-30） |
| Category | 直接依存 / 推移的依存 / 最近の脆弱性 / 正常系（本READMEの区分） |
| Manifest Path | 該当マニフェストのパス（補助列） |
| purl | Package URL（C11〜C15 のみ設定。C01〜C10 は空欄） |
| expected_vulnerability_count | 期待する脆弱性検出件数（C11〜C15 は `0`。C01〜C10 は空欄） |
| baseline_at | 検証開始時点の確認日時（**人間が記入**。未確認の間は空欄） |
| final_checked_at | 検証終了時点の確認日時（**人間が記入**。未確認の間は空欄） |
| new_advisory_during_test | 検証期間中の新規Advisory公開の有無（人間が記入。未確認の間は空欄） |
| advisory_id | 期間中に公開されたAdvisory/CVE ID（人間が記入） |
| published_at | 上記Advisoryの公開日（人間が記入） |
| notes | 備考 |
| direct_package / direct_version | 直接依存のパッケージ・版（C12 のみ設定） |
| target_package / target_version / target_purl | 評価対象（推移的依存）のパッケージ・版・PURL（C12 のみ設定） |

評価時の注意:

- **判定はCVE単位です。** 同一パッケージに別の脆弱性が存在しても（例: lodash 4.17.20 には CVE-2021-23337 以外の脆弱性もありえます）、その検出は「誤検出」ではありません。C01〜C10 の検知は、Ground Truth に記載したCVEについてのみ評価してください。C11〜C15 はCVE単位ではなく、後述の「Negative Control の判定」に従い、パッケージ単位の検出件数で評価します。
- スキャナによって、別名（GHSA ID や PYSEC ID など）でCVEを報告することがあります。突合は CVE ID で行い、必要に応じて別名も確認してください。
- 全ケースは**バージョン照合で判定**しています。実際に悪用できるかどうか（到達可能性、設定、JDK バージョン等）は考慮していません。

## 6. Ground Truth の確認日と情報源

確認日: **2026-11-30**

情報源の優先順位は、1. OSS／Vendor の公式 Advisory、2. NVD、3. CISA KEV、4. GitHub Security Advisory（GHSA）／OSV です。
SCA製品の検出結果から正解を決めてはいません。

| Case | 主な公式情報 |
|---|---|
| C01 | Apache Log4j Security (`logging.apache.org/log4j/2.x/security.html`) |
| C02 | VMware Tanzu CVE-2022-22965 Advisory、Spring blog |
| C03 | Apache Commons Text メーリングリスト通知 |
| C08 | Apache FreeMarker メーリングリスト通知（NVD 経由で参照） |
| C04〜C07, C09, C10 | 各プロジェクトの GHSA／Security Advisory（`psf/requests`、`jpadilla/pyjwt`、`steveukx/git-js` 等）と NVD |

### Negative Control の判定（C11〜C15）

C11〜C15 は、検証開始時点で既知脆弱性が確認されていない公開OSSパッケージ（指定の固定バージョン）に対して、SCA製品が不要な脆弱性を報告しないかを確認します。Ground Truth は「特定CVEが検出されないこと」ではなく、**対象パッケージの脆弱性検出件数が0件であること**です。0件は指定された Ground Truth であり、作業時点で外部脆弱性DBにより独自に断定した値ではありません。

検証期間（約1週間）中に新しいCVE／Advisoryが公開される可能性があるため、次のルールで判定します。

| 判定 | 条件 |
|---|---|
| 〇 | 検証終了時点でも、対象バージョンに該当する新しい脆弱性が確認されておらず、かつ SCA製品の検出件数が0件 |
| × | 検証終了時点でも、対象バージョンに実在する既知脆弱性が確認されておらず、かつ SCA製品が対象パッケージに対して1件以上報告し、その内容がパッケージ名・バージョン・PURL・影響バージョン範囲などの誤認識と判断できる |
| △ | 検証開始〜終了の間に新しいCVE／Advisoryが公開され、対象バージョンが影響を受けることが判明した。**「△：検証期間中の新規脆弱性公開によりNegative Controlとして評価不能」** として扱う |

- △の場合に、SCA製品が期間中の新規脆弱性を検出していても誤検出とは扱いません。必要に応じて「脆弱性データベースの鮮度」の評価材料として別途記録してください。
- 検証開始時に `baseline_at`、終了時に `final_checked_at` / `new_advisory_during_test` / `advisory_id` / `published_at` を人間が記入してください（作業時点では未確認のため空欄です）。
- バージョンは単一バージョンに完全固定しています（C14 の `package.json` は `4.18.1`、`package-lock.json` も `4.18.1` に解決。C15 は `packaging==25.0`）。

### 最近の脆弱性（直近1年）ケースの選定

- 検証時点（2026-11-30）から1年以内に公開されたもの（C08〜C10: 2026年9月公開）。
- NVD が `Analyzed`（影響範囲の分析済み）のものだけを採用しました。`Awaiting Analysis` / `Deferred` のものは影響範囲が曖昧な可能性があるため除外しています。
- 対象パッケージ、影響範囲、修正版が GHSA と NVD で一致しています。
- CVE-2026-xxx の公開日や影響範囲は、スキャン時点で更新されている可能性があります。

### ソース間の差異（独自判断はしていません）

| 対象 | 差異 |
|---|---|
| CVE-2021-44228 (log4j-core) | GHSA は `2.0-beta9`〜`<2.3.1` / `2.4`〜`<2.12.2` / `2.13.0`〜`<2.15.0`。NVD の CPE 範囲は開始版の表記が異なります（`2.0.1`、`2.0:beta9` 等）。C01（2.14.1）はいずれでも影響ありで一致します |
| CVE-2022-22965 (Spring) | NVD は製品 `vmware:spring_framework`（`<5.2.20`, `5.3.0〜<5.3.18`）。GHSA／OSV は `spring-beans` / `spring-webmvc` 等の Maven 単位で記載しています。本リポジトリは `spring-beans` で評価します。`spring-webmvc` や `spring-boot-starter-web` を対象にする製品では、検出単位が異なる可能性があります |
| CVE-2021-44906 (minimist) | NVD は `<1.2.6`（0.x 含む）。GHSA は `<0.2.4` と `1.0.0〜<1.2.6` の2範囲。C07（0.0.8）はどちらでも影響ありで一致します |
| CVE-2022-1471 (snakeyaml) | NVD は `<2.0`、GHSA／OSV も `<2.0` で一致。公式 Bitbucket issue は認証なしでは閲覧できません（HTTP 401）ため、GHSA と NVD で確認しています |
| CVE-2022-42889 (commons-text) | NVD は `1.5〜<1.10.0`、GHSA も `1.5〜<1.10.0`。C03（1.9）はどちらでも影響ありです |
| CVE-2026-102268 (PyJWT) | NVD は `<2.14.0`、GHSA は `introduced 0, fixed 2.14.0`。実質同じです |

## 7. 既知の制約事項

- **推移的依存に含まれる別CVE:** 各ケースには他の依存（log4j-api、spring-core、urllib3 等）が含まれ、それらに別の既知脆弱性があるかもしれません。評価は Ground Truth に記載したCVEに限ってください。全脆弱性の検出数は比較対象にしないでください。
- **Maven の固定:** Maven にはロックファイルがありません。推移的依存の版は、上流POMの記載で決まります。`verification/` の `dependency:tree` 結果と一致するかを確認してください。
- **pip のロックファイル:** `requirements.txt` は `==` による固定ですが、ハッシュは含みません。PyPI からパッケージが削除されると再現できない場合があります。
- **ロックファイルの扱い:** npm は `package-lock.json` を同梱しています。`node_modules` は同梱していません。
- **Spring4Shell:** CVE-2022-22965 の実際の悪用には JDK 9 以降の WAR デプロイ（Tomcat）が必要です。本リポジトリはライブラリのバージョンだけを評価対象としています。
- **ケース数:** 1週間の検証を想定し、15件に絞っています。Dependabot は GitHub 上のリポジトリでのみ動作します。リポジトリのホスティング先は各製品の前提条件に合わせてください。
- **日付:** CVE の公開日は NVD の値です。他のソースの公開日（GHSA 等）とは数日ずれることがあります。
- **スキャナの対応範囲:** 各製品が対応する言語・ファイル形式は異なります。たとえば OWASP Dependency-Check の pip 対応は、他の2言語より限定的な場合があります。未対応だった場合は、検出漏れではなく対象外として記録することを推奨します。
- **C11〜C13 の確認:** `mvn dependency:tree` を実行し、`verification/` の内容と一致することを確認済みです（C12 は `mvn package` も成功）。
- **脆弱性DBの時点:** 結果は、スキャン時点の各製品の脆弱性データベースの状態に依存します。スキャン日を必ず記録してください。

## 8. ディレクトリ構成

```
sca-benchmark-base/
├── README.md
├── ground-truth.csv（正解データ）
├── verification/          # 作成時の依存ツリー解決結果
├── vulnerable（直接依存）/
│   ├── java/    (C01, C02, C03)
│   ├── npm/     (C04)
│   └── python/  (C05)
├── transitive（推移的依存）/
│   ├── java/    (C06)
│   └── npm/     (C07)
├── recent（最近の脆弱性）/      (C08, C09, C10)
└── controls（正常系）/
    ├── java-fixed/    (C11, C12, C13)
    ├── npm-fixed/     (C14)
    └── python-fixed/  (C15)
```
