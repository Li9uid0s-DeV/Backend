# GlassiumOS 6 Backend

GlassiumOS 6 フロントエンド専用のステートレスバックエンドサーバー（Node.js / Express 5 / ESM）です。ユーザー認証・設定・お気に入り・履歴・セーブデータの永続化はフロントエンドから Firestore へ直接接続し、本サーバーは中継・AI推論・音楽/歌詞取得・Wisp/Bare 接続に専任します。

## ローカル起動

```bash
npm install
npm run lint
npm start
```

環境変数キーが未設定の状態でもクラッシュせず起動し、各AI/外部APIルートは安全なJSONフォールバックまたは `503` を返します。

## Render デプロイ設定

1. Render で Web Service（Node）を作成し、`render.yaml` または以下を設定します。
   - Build Command: `npm install`
   - Start Command: `npm start`
   - Health Check Path: `/api/health`
2. 環境変数（すべて任意・秘密値はダッシュボードで設定）:
   - `NODE_ENV=production`
   - `ALLOWED_ORIGINS`（カンマ区切り、例: `https://glassiumos.dpdns.org,https://li9uid0s-dev.github.io`）
   - `GEMINI_API_KEY`
   - `OPENROUTER_API_KEY`（既定で `:free` / `openrouter/free` のみ許可）
   - `DEEPL_API_KEY`
   - `TMDB_API_KEY`
   - `G4F_ENABLED`（既定 `false`）
   - `MONOCHROME_API_URL` / `TIDAL_PROXY_URLS`（カスタムノード利用時のみ）
   - `FIREBASE_PROJECT_ID` / `FIREBASE_SERVICE_ACCOUNT_JSON`（`/ws/connect` アカウントルーム検証用）

## フロントエンド接続

GlassiumOS 6 フロントエンドの `VITE_BACKEND_URL` にデプロイ先 URL（例: `https://backend-fnys.onrender.com`、末尾スラッシュなし）を設定してください。

## 起動確認

```bash
curl -sS http://127.0.0.1:3000/api/health
curl -sS http://127.0.0.1:3000/api/wisp-info
curl -i -X OPTIONS -H "Origin: https://glassiumos.dpdns.org" http://127.0.0.1:3000/api/health
```
