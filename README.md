# UltimateBlocker Chrome

究極のPC向けChrome広告ブロック拡張機能です。Manifest V3の静的
`declarativeNetRequest`、コスメティックフィルタリング、MAIN-world
scriptlet、動画広告防御、popup/popunder防御、surrogate API復旧を1つに統合しています。

GitHub Actionsは使いません。ビルド・検証・ZIP作成はローカルで実行します。

## 特徴

- 36のフィルタリストから約33万件の静的DNRルールを生成
- 広告/トラッカー/マルウェア/ポップアップ基盤のネットワーク遮断
- `removeparam`によるクリック計測パラメータ除去（トップレベル遷移を含む）
- `$cookie`ルールのdocument.cookie即時遮断、cookie jar cleanup、bareルールのCookie/Set-Cookieヘッダー除去
- `$to`、`denyallow`、`method`、party/domain/type条件、domain-scoped `*`ルールをDNRへ直接コンパイル
- `$header`ルールをChrome 128+のresponseHeaders条件へコンパイルし、広告サーバーのETag/Via/Link/独自ヘッダー指紋で遮断
- `$csp`をネットワーク段階のContent-Security-Policy追加へコンパイルし、meta CSPより早くanti-adblock scriptを抑制
- `$permissions`をPermissions-Policyヘッダーへコンパイルし、Topics、Protected Audience、Attribution Reporting、Private State Token等を無効化
- `$removeheader`と`##^responseheader()`でLocation/Refresh/Set-Cookie除去、request側Referer/User-Agent除去を実行
- Attribution Reporting/Topicsの広告計測ヘッダーをネットワーク段階で除去
- surrogate redirectによる互換性維持（Google IMA、AdSense、GPT、GA、popads等）
- scriptlet/inlineをdocument_startでMAIN world適用、procedural cosmeticもdocument_startで適用
- HLS/DASH/動画プレイヤー広告防御、popup decoy、アンチアドブロック検知回避
- サイト別ホワイトリスト（拡張アイコンから切替。network/早期防御の両方をバイパス）
- Web-accessible surrogate resourceを同梱し、単なるhard blockによるサイト崩壊を低減

## インストール

1. このリポジトリをcloneするか、配布ZIPを展開します。
2. Chromeで `chrome://extensions` を開きます。
3. 右上の「デベロッパーモード」を有効にします。
4. 「パッケージ化されていない拡張機能を読み込む」でこのディレクトリを選択します。

Chrome 128以降を対象にしています。

## ローカルビルド

```sh
python3 tools/update_filters.py
python3 tools/build.py
python3 tools/test_build.py
python3 tools/validate.py
python3 tools/browser_validate.py
python3 tools/package.py
```

`filters/cache/`はダウンロードキャッシュなのでGit管理対象外です。生成済みの
`dnr/`、`cosmetic-rules.js`、runtime payloadはリポジトリに含まれ、そのまま
load unpackedできます。

## 構成

- `manifest.json`: MV3 manifest、50個の有効な静的rulesetを宣言
- `dnr/ruleset_*.json`: 静的ネットワークルール
- `background.js`: ホスト別cosmetic/scriptlet解決、surrogate注入、allowlist
- `content.js`: isolated-world適用とsurrogate検出
- `video-shield.js`: MAIN-worldの動画広告・popup・ネットワーク防御
- `advanced-scriptlets.js`: scriptletライブラリ
- `extended-css.js`, `procedural-page.js`: procedural cosmetic engine
- `tools/build.py`: filter listからDNR/cosmetic payloadを生成
- `tools/test_build.py`: DNR/removeparam/domain変換の単体テスト
- `tools/validate.py`: manifest/DNR/resource/payload整合性検証
- `tools/browser_validate.py`: Ubuntu上の実ChromeでDNR/header/CSP/Permissions-Policy/cookie header/cosmetic/scriptlet/procedural/allowlist/surrogate/popup/videoを検証
- `tools/package.py`: 配布ZIP作成

## プライバシー

この拡張機能自体はデータを外部送信しません。フィルタ更新を実行した場合のみ、
`filters/sources.json`に列挙された upstream filter URLへダウンロードのため接続します。

## 構造的限界

MV3でもChrome拡張の権限境界は残ります。DRM保護映像の復号、closed Shadow DOMの完全観測、
ブラウザ内部/別拡張の通信制御、証明書やDNSレベルの完全な経路制御はできません。
それ以外の通常広告・動画広告・popup・アンチアドブロック経路は、静的DNRとMAIN-world
runtimeの両方で多層防御しています。

## License

GPL-3.0。 upstream components/filter listsの帰属は`NOTICE.md`と
`filters/sources.json`を参照してください。
