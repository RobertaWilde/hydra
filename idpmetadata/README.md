# idpmetadata：多租户 IdP 元数据轮换与登录信任组件

`idpmetadata` 针对 IdP 元数据轮换期间部分租户登录失败的问题，提供一套可直接嵌入登录网关、登录/同意服务或租户认证适配器的 Go 组件。它解析 SAML 2.0 `EntityDescriptor` 中的签名证书，按租户维护不可变元数据快照，把刷新、校验、发布、回退和登录验签放在同一套并发安全状态机里。

Hydra 本体通过外部 login/consent 应用完成最终用户认证，仓库中没有现成的多租户 SAML IdP 元数据存储。因此这个包以独立、零第三方依赖的方式交付轮换内核，并通过 `VerifySignature` / `VerifyLogin` 暴露给真实 SAML、OIDC 或自定义登录断言适配器。

## 需求对应关系

| 要求 | 实现方式 | 仓库内可复核的验证 |
| --- | --- | --- |
| 轮换期间登录成功率达标 | 新快照只在解析、实体 ID、有效期和证书校验通过后发布；登录路径读取不可变快照，并用当前代与上一代证书验签；演练器在轮换中持续并发登录 | `TestRunDrillTenRotationsAcrossThreeTenants` 断言 3 租户 × 10 轮中登录失败为 0、成功率为 1；`TestVerifyLoginAcceptsValidECDSAProof`、`TestVerifySignatureSupportsRSA` |
| 元数据刷新时延不超过 60 秒 | `DefaultRefreshTimeout=60s`，一次刷新的 fetch、parse、validate、commit 共用同一个带截止时间的 context；超过 60 秒的自定义配置会被钳制到 60 秒；指标记录最大时延和超预算次数 | `TestRefreshTimeoutIsEnforcedAndClampedToSixtySeconds`、`TestRunDrillTenRotationsAcrossThreeTenants` 断言 `RefreshMax <= 60s` 且 `RefreshOverBudget=0` |
| 刷新失败可回退 | 候选文档不修改 active 指针；网络错误、XML 错误、实体不匹配、过期和无有效证书都保留上一份好快照；`Rollback` 恢复有界历史中的上一代 | `TestFailedRefreshRetainsLastGoodSnapshotAndLoginPath`、`TestManagerRefreshCommitRollbackAndStatus`、`TestEntityIDMismatchRejectsCandidateAndKeepsNoSnapshot` |
| 并发刷新无竞争 | 每个租户有独立 flight map 和单飞调用；同一租户的并发 `Refresh` 合并为一次执行；快照发布使用每租户读写锁，快照对象发布后不可变；不同租户并行 | `TestConcurrentRefreshCallsAreCoalesced` 断言 16 个调用只触发 1 次 fetcher；全部测试可通过 `go test -race`；`TestRunDrill...` 用启动栅栏制造真正重叠的 4 个刷新调用 |
| 连续十次轮换无中断 | 每个租户连续完成 11 个代际（初始 + 10 次轮换），每一代都执行登录；默认只保留 1 个回滚快照，历史不随轮次无限增长；演练还注入 HTTP 500 和畸形 XML | `TestTenRotationsKeepBoundedHistoryAndLoginsSucceed`、`TestRunDrillTenRotationsAcrossThreeTenants`、CLI `rotatecheck --rounds=10 --tenants=3` |

## 状态与信任模型

每个租户的状态包含：

- `current *Snapshot`：当前登录路径使用的不可变快照。
- `history []*Snapshot`：默认只保留上一个成功代际，供 `Rollback` 使用。
- `lastError`、`lastRefreshed`、`lastLatency`：状态查询和告警依据。

一次刷新的顺序是：

1. 按租户合并并发调用。
2. 创建不超过 60 秒的刷新 context。
3. 通过 `Fetcher` 获取元数据，默认 `HTTPFetcher` 限制 4 MiB、10 次重定向和 HTTP/HTTPS scheme。
4. 用 `ParseSAMLMetadata` 解析 XML 和 X.509 证书；`use="encryption"` 的 KeyDescriptor 不进入签名信任集。
5. 校验租户 `ExpectedEntityID`、元数据 `validUntil`、证书有效期和可选自定义 `DocumentValidator`。
6. 构造 `TrustBundle`：新文档证书立即生效；若配置了 `GracePeriod`，上一代文档中未被新文档包含且仍有效的证书会保留到 `now+grace` 或证书到期时间，取较早者。
7. 在租户写锁内递增 generation 并原子替换 `current`。失败路径不触碰 `current`。

登录验证支持 ECDSA P-256/P-384/P-521 的 ASN.1 签名、RSA PKCS#1 v1.5 SHA-256 和 Ed25519。`LoginAssertion.SigningPayload` 是带版本前缀和租户/签发者/受众/时间/nonce 的规范化字节；接入真实 SAML 时，可把 XML-DSig 验签得到的签名值和待验载荷交给 `Manager.VerifySignature`，信任选择和轮换语义保持不变。

## 快速使用

```go
manager := idpmetadata.NewManager(
    idpmetadata.WithRefreshTimeout(60 * time.Second),
    idpmetadata.WithGracePeriod(2 * time.Minute),
    idpmetadata.WithHistoryLimit(1),
)

err := manager.RegisterTenant(idpmetadata.TenantConfig{
    ID:               "tenant-a",
    MetadataURL:      "https://idp.example/tenant-a/metadata",
    ExpectedEntityID: "https://idp.example/tenant-a",
    ExpectedAudience: "https://hydra.example/oauth2/token",
})
if err != nil {
    return err
}

// 启动时先加载最后一份可用元数据；失败时不要让服务进入无信任集状态。
snapshot, err := manager.Refresh(ctx, "tenant-a")
if err != nil {
    // 若已有本地缓存的 last-good document，可用自定义 Fetcher 先加载它。
    return err
}
_ = snapshot

// 后台轮换；ticker 触发的 Refresh 与登录请求并发安全。
go func() {
    ticker := time.NewTicker(5 * time.Minute)
    defer ticker.Stop()
    for range ticker.C {
        if _, err := manager.Refresh(context.Background(), "tenant-a"); err != nil {
            log.WithError(err).Error("IdP metadata refresh failed; keeping last-good snapshot")
        }
    }
}()

// 登录适配器验证规范化登录证明。
result, err := manager.VerifyLogin(ctx, &idpmetadata.LoginAssertion{
    TenantID:  "tenant-a",
    Issuer:    "https://idp.example/tenant-a",
    Audience:  "https://hydra.example/oauth2/token",
    Subject:   "user-123",
    KeyID:     certificateFingerprint,
    IssuedAt:  now.Add(-time.Second),
    ExpiresAt: now.Add(5 * time.Minute),
    Nonce:     nonce,
    Signature: signature,
})
```

需要回退时调用：

```go
previous, err := manager.Rollback(ctx, "tenant-a")
```

`Rollback` 会把当前快照放回回滚历史，因此连续调用可在最近两个代际之间切换；超过 `HistoryLimit` 的旧快照按有界队列丢弃。

## 验收命令

在仓库根目录使用 Go 1.27+：

```bash
# 单元测试与十轮状态机测试
go test ./idpmetadata/... -count=1

# 并发竞争检测
go test -race ./idpmetadata/... -count=1

# 关键并发和十轮场景重复 20 次
go test -race ./idpmetadata \
  -run 'TestRunDrillTenRotationsAcrossThreeTenants|TestConcurrentRefreshCallsAreCoalesced' \
  -count=20

# 可执行验收演练：3 个租户、每租户 10 次轮换、8 个登录 worker、每轮 4 个并发刷新
go run ./idpmetadata/cmd/rotatecheck --rounds=10 --tenants=3

# 机器可读报告
go run ./idpmetadata/cmd/rotatecheck --rounds=10 --tenants=3 --json
```

`rotatecheck` 使用 `httptest` 启动真实 loopback HTTP 服务，生成真实 ECDSA 证书和 SAML 元数据，在轮换期间运行并发登录，并注入 HTTP 500 与畸形 XML。成功时最后一行输出 `IDP_METADATA_ROTATION_OK`；登录失败、成功率低于阈值、刷新超过 60 秒或轮换轮数不完整时以非零状态退出。

一次本机复跑的人类可读结果为：30 次租户轮换全部完成，约 3.1k 次登录验证全部成功，`success_rate=1.000000`；35 次实际刷新执行中包含 2 次预期失败，最大刷新时延约 3.3ms，远低于 60 秒预算。该数字来自本机 loopback 演练，不代表生产 IdP 网络时延；生产部署应同时采集 `Metrics.Stats()` 中的 `RefreshMax`、`RefreshP99`、`RefreshOverBudget` 和登录成功率。

## 生产接入注意

- IdP 密钥轮换时，优先让新元数据同时包含旧、新两个签名证书，或把 `WithGracePeriod` 设为大于元数据传播和在途登录请求的最长时间。
- 多副本部署时，每个副本都应维护自己的不可变快照和单飞协调；若要求重启后立即使用上次成功文档，可实现 `Fetcher` 的本地 last-good 缓存或增加持久化 `SnapshotStore`，刷新协议不需要改变。
- `ExpectedEntityID` 和 `ExpectedAudience` 应按租户配置，避免一个租户的元数据文档被错误来源或错误签发者使用。
- 默认 HTTP fetcher 不做私网地址阻断；如果元数据 URL 可由租户或管理面控制，应在外层使用 Hydra 已有的 SSRF/HTTP client 策略，或自定义 `Fetcher` 接入允许列表和 mTLS。
- 这个包不依赖第三方 Go module，便于作为独立轮换内核复用；新增真实 SAML XML 签名适配器时，应继续以 `Snapshot.Trust` 为唯一证书来源，不要在验签路径上重新拉取元数据。
