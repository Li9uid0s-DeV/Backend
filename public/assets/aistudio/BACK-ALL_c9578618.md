# バックエンド全部入りプロンプト（AI Studio 用・1本）

AI Studio で **`Li9uid0s-DeV/GlassiumOS-backend`（バックエンド repo）** を開いて、下のコードブロック全体を1回だけコピペする。分割版（`BACKEND-FIXES.md` B1〜B4、`AI-FALLBACK.md` A2＋OpenRouter補足）の内容を、実行順のステップに再編した全部入り版。**分割版と二重に実行しないこと。** どちらか一方だけ使う。

## 前提（重要・先に読む）

- **本番 `backend-fnys.onrender.com` は repo のどれとも一致しない第4のバージョン**（2026-12-22 実測）。この repo の現 HEAD は `server.js` が途中で切れていて起動不能であり、本番はこの HEAD ではない。
- したがって、まず **Oki が Render ダッシュボードで接続先 repo/ブランチ/Root Directory/Start Command とデプロイ履歴を確認する**（手順は `README.md`）。これが先。これが分からないと「直したのに本番が変わらない」が起きる。
- **ステップ1（正本化）が終わる前に、この repo の main へ push して Render に再デプロイしないこと**（起動不能な現 HEAD で本番が落ちる）。
- 方針は「**この repo（GlassiumOS-backend）を正本化**し、本番で動いている機能を落とさずに、欠けているエンドポイントを追加する」こと。「6 FIX 2」仕様のバックエンド実装先 `koyeb-backend/server.js` は本番に届かないので、**`GlassiumOS-backend/server.js` に読み替える**。
- 参照できる実装がフロント repo 側に2系統ある：系統A `server.ts`（7,816行、Connect あり、ほぼ全エンドポイントあり）と系統B `koyeb-backend/server.js`（3,179行、entertainment/games/ai あり、Connect なし）。移植元として参照してよいが、丸ごとコピペではなく、この repo の構成（Express 5、ESM、`node server.js` 起動）に合わせて取り込むこと。
- OpenRouter は両対応方針：開発者キーはバックエンド環境変数 `OPENROUTER_API_KEY` に置いて `POST /api/ai/openrouter` で中継する（ステップ6）。BYOK（ユーザーが自分のキーを入れる形）はフロント側（`FRONT-ALL.md` ステップ10）で完結する。フロントへの開発者キー埋め込みは禁止。
- プロンプト冒頭にステップ実行プロトコルが入っている：Gemini には一度に全部やらせず、ステップを1つずつ実施させ、各ステップ完了ごとに変更ファイル一覧と起動確認結果を報告させてから次へ進む。失敗したらそこで止まって原因を報告させる。
- 各ステップの受け入れテストは Oki がスマホで確認するためのもの（デプロイ後）。通らなければ、その結果をそのまま Gemini に返して直させる。

## 本番で動いている機能（落としてはいけないもの・2026-12-22 実測）

- `GET /`、`/health`、`/api/health`、`/api/wisp-info`：200。health JSON には `status:"online"`, `ok:true`, `service:"GlassiumOS Backend"`, `aiConfigured`, `memoryMB`（rss/heapUsed）, `endpoints`（health/proxy/wisp/bare）, `wispEndpoint`, `bareEndpoint`, `capabilities`（wisp, bare, ultraviolet, scramjet, music, piped, invidious, soundcloud, roblox-wasm, entertainment, ai）, `timestamp` を含む。
- `/ws/connect`：WebSocket ハンドシェイク成功。`register` に対して `devices_update`（`roomMode:"lan"`, `connectionType:"lan"`）が返る。
- UV（`/uv/service/*`、新方式 odd-XOR / `b64u_` / 旧方式の互換）、Scramjet（`/scramjet/*`）、`/api/proxy`、`/wisp/`、`/bare/`。
- `/api/games/catalog`、`/api/entertainment/search`、`/api/entertainment/mapple/movies`。
- music 系：`/api/music/search`、`/api/music/info`、`/api/music/play`、`/api/music/lyrics`、`/api/music/piped`、`/api/music/invidious`、`/api/music/translate-lyrics`（POST）。
- `/api/youtube/search`、`/api/ai/chat`（POST、キー未設定時はフォールバック応答）、`/api/roblox/search`、`/api/roblox/thumb`、`/api/roblox/session`（POST）、`/api/roblox/wasm-proxy`、`/api/bing-wallpaper`、`/api/html-runner`、`/api/gdrive/html`・`folder`。

## 本番に無くてフロントが困っているもの（ステップ2で追加）

- `/api/weather`、`/api/weather/search`
- `/api/entertainment/player`、`/api/entertainment/video-proxy`、`/api/entertainment/tv`、`/api/entertainment/embed-proxy`
- `/api/music/artist`、`/api/music/album`
- `/api/music/ai-eq`（POST）、`/api/music/tidal-health`、`/api/music/download`
- `/api/genui/generate`（POST）

---

````
対象 repo: Li9uid0s-DeV/GlassiumOS-backend（Node.js / Express 5 / ESM、start は node server.js）
GlassiumOS バックエンドの修正・実装を、下記のステップ順に実施してください。

【前提警告（厳守）】
- 本番 backend-fnys.onrender.com は、repo のどれとも一致しない第4のバージョンが動いている（2026-12-22 実測）。この repo の現 HEAD は server.js が途中で切れていて起動不能であり、本番はこの HEAD ではない。
- 人間側で Render ダッシュボードの接続先（repo/ブランチ/Root Directory/Start Command）とデプロイ履歴の確認が先に行われる前提。ステップ1が終わる前に、この repo を本番へ再デプロイする前提の変更・指示をしないこと（起動不能な現 HEAD で本番が落ちる）。
- 方針は「この repo（GlassiumOS-backend）を正本化し、本番で動いている機能を落とさずに、欠けているエンドポイントを追加する」こと。「6 FIX 2」仕様のバックエンド実装先 koyeb-backend/server.js は本番に届かないので、この repo の server.js に読み替えること。
- 参照できる実装がフロント repo 側に2系統ある：系統A server.ts（7,816行、Connect あり、ほぼ全エンドポイントあり）と系統B koyeb-backend/server.js（3,179行、entertainment/games/ai あり、Connect なし）。移植元として参照してよいが、丸ごとコピペではなく、この repo の構成（Express 5、ESM、node server.js 起動）に合わせて取り込むこと。

【ステップ実行プロトコル（厳守）】
1. 一度に全部やらないこと。ステップ1から順番に、1ステップずつ実施すること。
2. 各ステップの開始時に「ステップN: （タイトル）を開始します」と宣言し、対象ファイルを確認してから着手すること。
3. 各ステップの完了ごとに、次を報告してから次のステップへ進むこと：
   - 変更したファイル一覧と、各ファイルで何を変えたかの要約
   - 起動確認結果（node server.js で起動するか、主要エンドポイントが応答するか）。実行できない環境なら、その旨と代替確認（構文・参照の目視確認）の結果
   - そのステップの【完了条件】を1つずつ満たしたかどうかの自己判定
4. 途中で失敗・不明点・前提と実コードの食い違いが出たら、そこで止まって原因と選択肢を報告すること。勝手に先のステップへ進んだり、推測で仕様を変えたりしないこと。
5. コード出力は省略禁止。「// ...既存のコード...」のような省略記号で既存コードを飛ばさないこと。変更するファイル・関数は、コピー＆ペーストしてそのまま置き換えられる完全なコードで出すこと。差分形式で出す場合も、変更箇所の前後が完全に分かる形にすること。server.js 全体の再出力が必要な場合は、その旨を冒頭に書くこと。
6. 既存機能（Bare / Ultraviolet / Scramjet / Wisp、CORS、既存エンドポイント、/ws/connect のプロトコル）は削除・破壊しないこと。
7. 未インストールのパッケージを勝手に使わないこと。追加が必要な場合は、そのステップの冒頭に npm install コマンドを明記すること。
8. 秘密情報（APIキー等）をコードに書かないこと。環境変数で受けること。GEMINI_API_KEY 未設定は意図的であり、未設定でもサーバーが起動し、AI系は「未設定」と分かる応答を返すこと。

================================================================
ステップ1: 正本化：起動可能化＋本番機能の維持
================================================================

【対象ファイル】server.js、package.json

【現状の問題】
- server.js は1,203行目（/api/roblox/search ハンドラの fetch オプション途中、headers: { 'User-Agent': BROWS）で文の途中で切れており、listen も無い。そのままでは起動できない。
- package.json の依存は express ^5.1.0 / @tomphttp/bare-server-node / wisp-server-node / @google/genai で、ws が無いため Glassium Connect（/ws/connect）を実装できない構成になっている。
- 本番はこの repo の HEAD ではなく、repo のどれとも一致しない別バージョンが動いている。本番で動いている機能一覧は下記の通りで、これらを全て満たす形にすること。

【本番で動いている機能（維持必須）】
- GET /, /health, /api/health, /api/wisp-info：health JSON（status:"online", ok:true, service:"GlassiumOS Backend", aiConfigured, memoryMB{rss,heapUsed}, endpoints{health,proxy,wisp,bare}, wispEndpoint, bareEndpoint, capabilities[wisp,bare,ultraviolet,scramjet,music,piped,invidious,soundcloud,roblox-wasm,entertainment,ai], timestamp）
- /ws/connect：WebSocket。register に対して devices_update（roomMode, devices[]）を返す Glassium Connect ハブ。account ルーム（uid あり→ account_<uid>）と lan ルーム（uid なし→ 接続元IPのハッシュ）のグルーピング、transfer_playback / remote_command の転送、切断・タイムアウト時の devices_update 再配信を含む。
- UV /uv/service/*（新方式 odd-XOR、b64u_ 形式、旧方式の互換デコード）、Scramjet /scramjet/*、/api/proxy、/wisp/、/bare/
- /api/games/catalog、/api/entertainment/search、/api/entertainment/mapple/movies
- /api/music/search、/api/music/info、/api/music/play、/api/music/lyrics、/api/music/piped、/api/music/invidious、/api/music/soundcloud、/api/music/stream-proxy、/api/music/translate-lyrics（POST）
- /api/youtube/search、/api/ai/chat（POST。GEMINI_API_KEY 未設定時はエラーではなく「未設定」と分かるフォールバック応答）、/api/roblox/search、/api/roblox/thumb、/api/roblox/session（POST）、/api/roblox/wasm-proxy、/api/bing-wallpaper、/api/html-runner、/api/gdrive/html、/api/gdrive/folder
- CORS：フロント（https://glassiumos.dpdns.org 等）からの接続を許可する。script.google.com からの接続も許可すること（過去に必要だった）。

【やること】
1. server.js の切断箇所を補完し、ファイル全体が構文的に完結して listen まで到達するようにする。
2. ws を依存に追加し（冒頭に npm install ws を明記）、/ws/connect ハブを実装する。既存の Wisp/Bare の WebSocket 処理と競合しないよう、upgrade の振り分けを明確にすること。
3. 上記「維持必須」のエンドポイントが全て存在し、本番と同じ応答形式を返すようにする。不足分は、フロント repo の server.ts（系統A）と koyeb-backend/server.js（系統B）の実装を参照して移植してよい。ただし丸ごとコピペではなく、この repo の構成に合わせること。
4. 未知の /api/* には JSON 形式の404（{ok:false, error:...}）を返す（本番は現在 Express 標準HTMLだが、フロントが扱いやすい JSON に統一する）。
5. 環境変数は PORT（Render が渡す）を尊重する。GEMINI_API_KEY 等の秘密情報はコードに書かず環境変数から読む。未設定でも起動すること。

【壊してはいけないもの】
- Bare / Ultraviolet / Scramjet / Wisp の既存処理と符号化互換（新方式 odd-XOR / b64u_ / 旧方式）。
- health 応答の形式（フロントの診断機能が依存している）。
- /ws/connect のプロトコル（register / devices_update / transfer_playback / remote_command / ping）。

【完了条件】
- node server.js で起動し、PORT で待ち受ける。
- 上記エンドポイント一覧が全て応答する（404 にならない）。
- /ws/connect に接続して register を送ると devices_update が返る。
- GEMINI_API_KEY 未設定でも起動し、/api/ai/chat がフォールバック応答を返す。

【受け入れテスト（スマホ・デプロイ後）】
1. ブラウザで https://backend-fnys.onrender.com/api/health を開き、ok:true と memoryMB を含む JSON が返ること。
2. https://backend-fnys.onrender.com/api/games/catalog と /api/entertainment/search?q=Naruto が200でデータを返すこと。
3. GlassiumOS のブラウザアプリで任意サイトが開けること（UV/Scramjet が壊れていないこと）。
4. 音楽検索と再生が今まで通りできること。
※ このステップのデプロイは Render 接続先確認の後。接続先がこの repo でない場合は、先に接続先を切り替えるか、切り替え手順を人間と確認すること。

================================================================
ステップ2: 欠落エンドポイントの追加
================================================================

【対象ファイル】server.js（必要に応じてモジュール分割可）

【追加するエンドポイントと、フロントが期待する応答】
1. GET /api/weather（呼び出し元: Weather.tsx:303、LockScreen.tsx:170、CalendarApp.tsx:382）
   期待: {temp, humidity, condition, high, low, daily} を含む JSON。地点パラメータはフロントの呼び出し形式に合わせること（フロント repo の Weather.tsx を確認すること）。
2. GET /api/weather/search（Weather.tsx:387）
   期待: 地点候補の配列。日本語クエリ（「横浜」「横浜市」「京都」等）でも候補が返ること。Open-Meteo Geocoding（language=ja）等を使い、接尾辞（市/区/府/県）付きでも当たるようにすること。0件時は空配列ではなく、フロントが「見つかりません」を表示できる形にすること。
3. GET /api/entertainment/player（Entertainment.tsx:955、iframe src として使われる）
   期待: プレイヤーHTML。tmdbId/imdbId/youtubeId 等のパラメータはフロントの呼び出し形式に合わせること。IDが無い場合は真っ黒なページではなく、理由が分かるエラーHTMLを返すこと。
4. GET /api/entertainment/video-proxy（Entertainment.tsx:935、iframe src）
5. GET /api/entertainment/tv（Entertainment.tsx:866）TV詳細
6. GET /api/entertainment/embed-proxy（backendConfig.ts:641 の書き換え対象）
7. GET /api/music/artist（proxyService.ts:3659）アーティスト詳細
8. GET /api/music/album（proxyService.ts:3758）アルバム詳細
9. POST /api/music/ai-eq（MusicEqualizerPanel.tsx:337）EQ設定
10. GET /api/music/tidal-health（proxyService.ts:2674）Tidalプロキシ死活
11. GET /api/music/download（proxyService.ts:2709）ダウンロード用URL
12. POST /api/genui/generate（genui/catalog.ts:180）期待: {summary, spec, model}。GEMINI_API_KEY 未設定時は、フロントが通常チャットへフォールバックできるよう、configured:false を含む応答を返すこと（200でエラー文を reply に入れる形にしない）。

【参照してよい実装】
フロント repo の server.ts（系統A）には上記のほぼ全てがあり、koyeb-backend/server.js（系統B）には weather / entertainment player系 / music artist・album がある。移植元として参照してよいが、この repo の構成に合わせ、TMDBキー等の秘密情報は環境変数（TMDB_API_KEY 等）から読む形にすること。ハードコードされたキーを移植しないこと。

【壊してはいけないもの】
- 既存エンドポイントの応答形式。health / /ws/connect / UV・Scramjet・Wisp の動作。
- GEMINI_API_KEY 未設定でも起動すること。

【完了条件】
- 上記12エンドポイントが404にならず、フロントの期待形式で応答する。
- /api/weather/search?q=横浜 で候補が返る。
- エンタメ作品の再生が開始するか、失敗時は理由が分かる応答になる。
- /api/genui/generate がキー未設定時に configured:false を返す。

【受け入れテスト（スマホ・デプロイ後）】
1. https://backend-fnys.onrender.com/api/weather/search?q=横浜 を開き、候補が返ること。
2. GlassiumOS の天気アプリで日本語検索が安定して当たること。
3. エンタメアプリで作品を再生し、再生が始まるかエラー理由が表示されること（真っ黒で止まらないこと）。
4. 音楽アプリでアーティスト詳細・アルバム詳細が開けること。

================================================================
ステップ3: バックエンドセキュリティ（CORS / SSRF / Connect認可 / キー除去）
================================================================

【対象ファイル】server.js、.env.example

【現状の問題】
1. CORS 全反射＋credentials 許可。任意 Origin を反射し Access-Control-Allow-Credentials: true を返すため、どのサイトからでもバックエンドAPI（プロキシ含む）を叩ける。script.google.com からの接続許可は過去に必要だった経緯がある。
2. /api/proxy に SSRF 防御が無い。?url= を検証なしに fetch するため、内部アドレスやメタデータエンドポイントへの到達に使われ得る。フロント repo の server.ts:807-847 には検証関数があるが、こちらに未移植。
3. Glassium Connect の認可が自己申告 userId 依存で、Firebase トークン検証が無い。UID を知る者は他人の account ルームに入ってリモコン操作（remote_command / transfer_playback）ができる。Origin チェック・maxPayload も無い。同一Wi-Fi判定は x-forwarded-for 先頭の /24 で、キャリアNATの他人と同室になり得る。
4. TMDBキー等の秘密情報がコード側に残る経路がある（フロント repo server.ts のハードコード。※キー再発行は人間が行う）。この repo では環境変数のみで受ける形に統一すること。

【やること】
1. CORS は許可リスト方式にする：https://glassiumos.dpdns.org、https://li9uid0s-dev.github.io、script.google.com（Apps Script 経由の利用がある場合）、localhost（開発用）。credentials は必要なオリジンにだけ許可する。許可リストは環境変数で上書き可能にする。
2. /api/proxy（および同様に任意URLを fetch する箇所）に SSRF 防御を入れる：http/https のみ許可、プライベートIP・ループバック・リンクローカル・クラウドメタデータ（169.254.169.254 等）への解決を拒否、リダイレクト先も再検証、タイムアウトと最大レスポンスサイズを設定する。
3. /ws/connect の account ルームは、Firebase IDトークンを検証してから uid を確定する（クライアントが送る自己申告 uid を信用しない）。トークンが無い/無効な場合は lan ルームに落とすか接続を拒否する。Origin チェックと maxPayload（例: 64KB）を入れる。lan ルームの判定は /24 ではなく接続元IPそのもののハッシュを基本とし、キャリアNATで他人と同室になるリスクをコメントに明記する。
4. 秘密情報は全て環境変数から読む。コード内にキー・トークンの実値や base64 断片を残さない。.env.example はプレースホルダのみにする。

【壊してはいけないもの】
- フロント（glassiumos.dpdns.org）からの通常利用。UV/Scramjet/Wisp/Bare の動作。
- /ws/connect のプロトコル形式（register / devices_update / transfer_playback / remote_command）。トークン追加は後方互換にし、トークン無しクライアントは lan ルームとして扱う。
- GEMINI_API_KEY 未設定でも起動すること。

【完了条件】
- 許可リスト外の Origin からの API 呼び出しが CORS で弾かれる。フロントからは今まで通り使える。
- /api/proxy?url=http://169.254.169.254/ 等が拒否される。通常の外部サイトのプロキシ表示は今まで通り動く。
- 他人の uid を自己申告しても account ルームに入れない。トークン無しでは lan ルームになる。
- repo 内に秘密情報の実値が残っていない。

【受け入れテスト（スマホ・デプロイ後）】
1. GlassiumOS のブラウザアプリ・音楽・エンタメが今まで通り動くこと（CORS で壊れていないこと）。
2. Cast で同一Wi-Fi内の端末同士が見えること（lan ルームが壊れていないこと）。
3. ログイン状態で別ネットワークの端末同士が見えること（account ルームがトークン検証後も動くこと）。

================================================================
ステップ4: 「6 FIX 2」Connect 仕様の差分確認と不足分の実装
================================================================

【対象ファイル】server.js（/ws/connect ハブ）
前提: 仕様書の実装先は koyeb-backend/server.js と書かれているが、それは本番に届かないため、この repo（GlassiumOS-backend）の server.js に実装すること。/ws/connect ハブ自体は本番で既に動いている（register → devices_update を実測確認済み）ので、ゼロから作り直すのではなく、現行実装と下記仕様の差分を確認して不足分だけを補うこと。

【仕様】
1. ルーム自動グルーピング（優先順位順）:
   - Glassium Account ログイン時: クライアントが送る uid（Firebase Auth のユーザーUID）でルームIDを account_<uid> とし、接続種別フラグは 'account'。異なるネットワークの同一アカウント端末同士が連携できること。※認可はステップ3のトークン検証と整合させること（自己申告 uid のみで account ルームに入れない）。
   - 未ログイン時: 接続元IP（x-forwarded-for 先頭、無ければ socket.remoteAddress）を crypto で SHA-256 ハッシュ化し、ルームIDを lan_<ipHash>、接続種別フラグは 'lan'。同じ回線の端末同士だけが見えること。
2. 共通JSONプロトコル:
   - クライアント→サーバー register: {type:"register", deviceId, deviceName, deviceType:"desktop|chromebook|mobile|tablet", uid:string|null, isPlaying, currentTrack}
   - サーバー→ルーム内全クライアント devices_update: 端末の参加・離脱・名前変更・再生状態更新のたびに {type:"devices_update", roomMode:"account|lan", devices:[{deviceId, deviceName, deviceType, connectionType:"account|lan", isPlaying, currentTrack:{title,artist,artwork}, lastSeen}]} をブロードキャストする。
   - transfer_playback / remote_command は targetDeviceId 指定で対象デバイスへ転送する。
     transfer_playback: {type:"transfer_playback", fromDeviceId, targetDeviceId, track, currentTime, isPlaying, queue}
     remote_command: {type:"remote_command", fromDeviceId, targetDeviceId, command:"play|pause|next|prev|seek|volume", value}
   - 切断時、および60秒応答がないゴースト端末はルームから削除し、devices_update を再配信する。ping/pong による死活確認を入れること。
3. フロント側クライアント（src/os/glassiumConnectService.ts）が送る register / state_update / transfer_playback / remote_command / ping と、受信を期待する devices_update / transfer_playback / remote_command に互換であること。state_update を受けたら devices_update を再配信すること。

【壊してはいけないもの】
- 既存の /ws/connect プロトコル互換（現行フロントがそのまま動くこと）。
- Wisp/Bare の WebSocket 処理との競合回避（upgrade 振り分け）。
- 既存エンドポイントと CORS。

【完了条件】
- 同一アカウント・別ネットワークの2端末が互いを一覧表示できる。
- 未ログイン・同一Wi-Fiの2端末が互いを一覧表示でき、別ネットワークの他人とは混ざらない。
- transfer_playback で再生位置ごと引き継がれ、remote_command で相手を操作できる。
- 端末を閉じると60秒以内に一覧から消える。

【受け入れテスト（スマホ2台、またはスマホ＋別ブラウザ）】
1. 両方で GlassiumOS にログインし、Cast 一覧に互いが Glassium Account バッジ付きで出ること。
2. 片方で再生中の曲をもう片方へ転送し、再生位置が引き継がれること。
3. 片方のタブを閉じ、1分以内に一覧から消えること。

================================================================
ステップ5: g4f 経由の無料AI経路（任意・フロントのフォールバックチェーン先頭段）
================================================================

【対象ファイル】server.js（必要に応じてモジュール分割・別プロセス構成可）
g4f の現実を先に明記しておく：
- g4f（gpt4free）はプロバイダ集約ライブラリであり、ブラウザから直接は使えない。サーバー側で g4f API を立てるか、公開インスタンスに依存する形になる。
- プロバイダは頻繁に壊れる（仕様変更・ブロック・停止）。「一番に置くが、壊れたら次段へ落ちる」前提の設計が必須で、g4f 単独に依存しない。
- 各プロバイダの規約的にはグレー。機密情報・個人情報を送る経路にはしない。
- Render 無料枠ではコールドスタート（初回応答が数十秒遅れる）とメモリ制限（512MB級）が効く。Python プロセスを Node の Express と同居させる場合はメモリと起動時間に注意し、別サービスに分ける選択肢も検討すること。無料枠で常時起動はできない前提で、フロント側タイムアウト（初回応答まで8秒目安）との兼ね合いを設計すること。
- このステップは任意。ステップ1（正本化）が終わる前に本番へデプロイしないこと。

【やること】
1. エンドポイント: POST /api/ai/g4f（または既存 /api/ai/chat への provider 指定として統合。どちらにしたか明記すること）。リクエストはフロントの共通形式（messages 配列、model 指定任意、Think Level 相当の reasoning_effort 任意）を受け、応答は { reply, provider: "g4f", model, configured: true } 形式。失敗時は HTTP エラーまたは { configured: false, error: "..." } を返し、フロントが即座に次段へ落ちられるようにすること。エラー文を200の reply に入れて成功を装わないこと（現行フロントがそれでフォールバックしなかった経緯がある）。
2. g4f の実行方式を次のどちらかで実装し、選んだ理由を明記すること:
   (a) Python の g4f を別プロセス/別サービスとして立て、Express から内部HTTPで呼ぶ。Render 無料枠のメモリ（512MB級）とコールドスタートへの影響、プロセス管理（起動失敗時に Express 全体を落とさないこと）を設計に含めること。
   (b) Node 側で g4f 相当のプロバイダ呼び出しを実装する。プロバイダごとの壊れやすさを前提に、プロバイダ一覧は設定で差し替え可能にし、1プロバイダの死活で全体が止まらないこと。
   どちらでも、プロバイダ選択は自動（使えるものを順に試す）を既定とし、全体のタイムアウトはフロントの初回応答8秒目安に収まるよう、サーバー側でも上限（例: 7秒）で打ち切って失敗を返すこと。ストリーミングできる場合は SSE 等で逐次返すこと。公開インスタンス依存は可用性・規約・機密の面で最も弱いので原則は自前で立て、公開インスタンスを使う場合はその旨とリスクを設定・コメントに明記すること。
3. ヘルスチェック: GET /api/ai/g4f/health（または /api/health の capabilities / aiConfigured への追加）で、g4f 経路が現在使えるかを軽量に返すこと。ヘルスチェック自体がプロバイダ枠を大きく消費しないこと。フロントはこれを見て段を飛ばす判断をする。
4. レート制限と保護: この経路は全ユーザーがバックエンドの出口IPを共有し、プロバイダ側の IP 単位制限を受ける。IP単位・全体のレート制限、同時実行数の上限、リクエストサイズ上限を付けること。CORS はステップ3の許可リスト方針に従うこと（全反射＋credentials にしない）。
5. ログとプライバシー: プロンプト本文をログに残さないこと。g4f 経路が規約グレー・機密送信不可であることを、health 応答か設定ドキュメントに明記し、フロントの注意表示と対応させること。
6. 環境変数: 有効/無効（例: G4F_ENABLED）、プロバイダ指定、タイムアウト等は環境変数で受け、未設定時は経路を無効として configured:false を返すこと（サーバー自体は起動すること）。

【壊してはいけないもの】
- 本番で動いている既存機能一式（health 形式、/ws/connect、UV/Scramjet//api/proxy、games catalog、entertainment search、music系等。ステップ1の「維持必須」一覧）。
- /api/ai/chat の既存応答形式（フロント互換）。形式を変える場合はフロント側と同時に変える前提で明記すること。

【完了条件】
- POST /api/ai/g4f に messages を送ると、使えるプロバイダがある場合は reply と provider/model が返る。無い場合は速やかに（目安7秒以内）configured:false / エラーが返り、フロントが次段へ落ちられる。
- GET /api/ai/g4f/health が現在の可用性を返し、g4f 停止時もサーバー全体は正常に応答する。
- G4F_ENABLED 未設定でもサーバーが起動し、経路は無効として正直に返る。
- プロンプト本文がログに残らない。レート制限が効く。

【受け入れテスト（PC前提＋スマホで確認できる範囲）】
1. デプロイ後、ブラウザで https://backend-fnys.onrender.com/api/ai/g4f/health を開き、可用性が JSON で返ること（コールドスタートで初回が遅いのは許容。2回目が速いこと）。
2. GlassiumOS のAIアシスタントで質問し、経路表示が g4f になるか、g4f が使えない場合は自動で次段（LLM7等）の経路名で応答が返ること。どちらでも固まらないこと。
3. 連続で質問しても、枠切れ時にエラーで止まらず次段へ落ちること。
4. Render のログにプロンプト本文が残っていないこと（ダッシュボードで確認）。

================================================================
ステップ6: OpenRouter バックエンド経由エンドポイント（両対応のバックエンド側）
================================================================

【対象ファイル】server.js
OpenRouter は両対応方針：開発者キーはここ（バックエンド環境変数）に置いて中継し、BYOK（ユーザーが自分のキーを入れる形）はフロント側で完結する。フロントに開発者キーを埋め込むことは禁止（漏洩＋全ユーザーで枠共有）。このステップはステップ1（正本化）完了後に行うこと。

【やること】
1. POST /api/ai/openrouter: フロントの共通形式（messages 配列、model 指定任意）を受け、環境変数 OPENROUTER_API_KEY で OpenRouter の OpenAI互換API（https://openrouter.ai/api/v1/chat/completions）へ中継する。応答は { reply, provider: "openrouter", model, configured: true } 形式。無料モデル（モデルIDに :free 接尾辞）を使うこと。
2. OPENROUTER_API_KEY 未設定時は { configured: false, error: "..." } を速やかに返し、フロントが段を飛ばせるようにすること。サーバー自体は起動すること。
3. 無料枠は約20リクエスト/分、1,000/日で全ユーザー共有。IP単位・全体のレート制限と同時実行数上限を付け、429 はそのままフロントへ伝えて次段へ落とさせること（リトライで枠を焼かない）。
4. モデルIDは環境変数（例: OPENROUTER_MODEL）で差し替え可能にし、:free モデル一覧の変更に追従できるようにすること。
5. プロンプト本文をログに残さないこと。CORS はステップ3の許可リスト方針に従うこと。キー文字列がレスポンス・ログ・repo のどこにも出ないこと。

【壊してはいけないもの】
- 既存エンドポイントと /api/ai/chat の応答形式。health / /ws/connect / UV・Scramjet・Wisp の動作。
- GEMINI_API_KEY / OPENROUTER_API_KEY 未設定でも起動すること。

【完了条件】
- キー設定時に reply が返る。キー未設定時に configured:false が返る。
- 枠切れ（429）時にフロントが次段へ落ちられる形で返る。
- キー文字列がレスポンス・ログ・repo のどこにも出ない。

【受け入れテスト（スマホ・デプロイ後）】
1. Render の環境変数に OPENROUTER_API_KEY を入れた状態で、GlassiumOS のAIアシスタントで質問し、経路表示が OpenRouter になって応答が返ること（他経路をOFFにした場合）。
2. 環境変数を外した状態では段が自動で飛ばされ、次段の経路名で応答が返ること。
3. Render のログにプロンプト本文とキーが残っていないこと（ダッシュボードで確認）。

================================================================
全ステップ完了時の報告
================================================================
全ステップが終わったら、次をまとめて報告すること：
- ステップごとの完了/未完了と、未完了がある場合はその理由
- 変更ファイルの全一覧
- 起動確認の最終結果（node server.js 起動、主要エンドポイント応答、/ws/connect ハンドシェイク）
- 人間側で必要な作業（Render接続先切り替え、環境変数設定 TMDB_API_KEY / OPENROUTER_API_KEY / G4F_ENABLED 等、キー再発行）が残っていればその一覧
````

## 補足

- 無料AI経路（g4f、OpenRouter無料枠等）は枠・モデル・規約が頻繁に変わり、ある日突然死ぬ前提。フロント側チェーン全体が「どれか1つが生きていれば答える」形になっていることが重要で、バックエンド側の各経路は失敗を速く・正直に返すことが最優先。
- OpenRouter は登録とキーが必要な分、匿名経路より安定しやすいが、開発者キーで全ユーザーを賄うと無料枠（約20/分、1,000/日）を共有してすぐ枯れるため、利用者が増えたら BYOK 誘導か有料化の判断が要る。両対応（バックエンド経由＋BYOK）にしてあるのはそのため。
