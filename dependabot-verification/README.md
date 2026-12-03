# Dependabot Alerts 検証の記録(2026-12-03)

ベンチマーク(C01〜C15)に GitHub Dependabot Alerts を適用した結果と、判定に使ったスクリプト。ベンチマーク本体のファイルではない。

- `scripts/judge_cases.py`: ground-truth.csv とアラートの JSON を突き合わせて C01〜C15 を判定する。
  - 使い方: `python3 -I scripts/judge_cases.py ground-truth.csv results/alerts_final_check.json`
- `results/alerts_baseline_standard_2026-12-03.json`: 標準設定の結果(アラート60件)。判定は `judge_baseline_standard.tsv`(検出率90%、誤検出率0%)。
- `results/alerts_after_maven_submission_2026-12-03.json`: Maven 依存関係送信を追加した後の結果(104件)。判定は `judge_after_maven_submission.tsv`(100%、0%)。
- `results/alerts_final_check.json`: 終了時点の確認(2026-12-03 12:35 JST、104件)。判定は `judge_final_check.tsv`。
- `.github/workflows/maven-dependency-submission.yml`: Maven の推移的依存を Dependency graph に送るワークフロー。
- `verification-extra/pom.xml`: 動作確認用(CVE-2024-38816、CVE-2025-48924)。ベンチマークの15ケースとは無関係。
- `results/alerts_template_trial.json`: CI/CDテンプレートの導入手順を、まっさらなリポジトリ(sca-template-trial、spring-boot-starter 2.5.14のみ)で試した結果。Maven依存関係送信のあと、推移的依存のアラートが30件出た(snakeyaml CVE-2022-1471 を含む)。
