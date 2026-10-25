# Deferred Snippets (交付不应用)

## (a) ResponseAuditLedger patch — user/response_server.cpp

在 `ResponseAuditLedger` 各 Attempt/Outcome 写入行追加 chain 字段，复用 alerter 同款 Sha256Hex + ChainHashFor，状态成员 `auditChainSeq_`/`auditChainPrev_` 需加到 `ResponseAuditLedger` 类（header 仅追加私有字段，不改接口）。

```diff
--- user/response_server.h
@@ ResponseAuditLedger private
-    bool pendingAttempt_ = false;
+    bool pendingAttempt_ = false;
+    uint64_t auditChainSeq_ = 0;
+    std::string auditChainPrev_ = std::string(64,'0');
     std::string pendingRequestId_;
```

```diff
--- user/response_server.cpp (Open 尾部 Resume)
+ // Resume chain tail (1 MiB bounded) — scan for last chain_seq/hash
+ { std::ifstream in(path, std::ios::binary); if(in){ in.seekg(0,std::ios::end); auto sz=in.tellg(); size_t tail=(size_t)std::min<std::streamoff>(sz,1024*1024); in.seekg(sz-(std::streamoff)tail); std::string buf(tail,'\0'); in.read(buf.data(),tail); std::istringstream ss(buf); std::string line; uint64_t last=0; std::string lastH; while(std::getline(ss,line)){ try{ auto v=jsonlite::parse(line); auto* cs=v.find("chain_seq"); auto* ch=v.find("chain_hash"); if(cs&&ch) last=std::max(last,(uint64_t)cs->number), lastH=ch->str; }catch(...){}} if(last) { auditChainSeq_=last; auditChainPrev_=lastH; } } }

--- Attempt/Outcome 构造 line 后
-    std::string line = "{\"record_type\":\"attempt\",...
+    // chain wrap
+    std::string base = "{\"record_type\":\"attempt\",...
+    uint64_t seq=auditChainSeq_+1; std::string prev=auditChainPrev_; std::string pHash=Sha256Hex(base); std::string ch=ChainHashFor(seq,prev,pHash);
+    std::string line = base.substr(0,base.size()-1)+",\"chain_seq\":"+std::to_string(seq)+",\"chain_prev\":\""+prev+"\",\"chain_hash\":\""+ch+"\"}";
+    // 写盘后 auditChainSeq_=seq; auditChainPrev_=ch;
```

对 `Outcome`, `AttemptQuarantine`, `OutcomeQuarantine`, `AttemptIsolation` 等同理（`base` 为原 line 不含 `\r\n`，追加后补 `\r\n`）。

## (b) console/server.js routes — GET /api/audit/chain/verify

锚点：紧邻 `app.get('/api/response/audit'` 块之后、`/api/stats` 之前（非 `/api/response/*` 专属区，避免冲突）。权限 `auth('read')` 或 `auth('admin')` 择一，建议 `auth('read')` 与 `/api/alerts` 一致；若需更严用 `admin`。

```js
const { verifyFile } = require('./audit_chain');
app.get('/api/audit/chain/verify', auth('read'), (req, res, next) => {
  try {
    const file = boundedString(req.query.file, 'file', 32, true);
    if (!['alerts','incidents','response'].includes(file)) throw new ValidationError('file must be alerts|incidents|response');
    const map = { alerts: files.alerts, incidents: path.join(dataDir,'incidents.jsonl'), response: files.audit };
    if (Object.keys(req.query).some(k=>k!=='file')) throw new ValidationError('unknown query param');
    const result = verifyFile(map[file]);
    res.json(result);
  } catch(e){ next(e); }
});
```

不改 `console/server.js` 文件，仅交付此 snippet。
