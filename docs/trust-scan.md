# OKX.AI Pay-Safe trust scan

Generated 2026-12-05T08:01:14.183Z. One unpaid request per endpoint to capture the x402 challenge; Pay-Safe /check-payment against the listing. No payments, no signatures.

| Metric | Count |
|---|---|
| services | 68 |
| challenge | 43 |
| allow | 15 |
| warn | 28 |
| deny | 0 |
| no_challenge | 25 |
| unreachable | 0 |
| invalid | 0 |

## Reasons

| Rule | Services |
|---|---|
| `fresh_recipient` | 19 |
| `eip712_domain_mismatch` | 6 |
| `multiple_payees` | 2 |
| `endpoint_domain_suspicious` | 1 |
| `unknown_settlement_asset` | 1 |

## Findings

- **WARN fresh_recipient** in Closure Discount by Duration (sid 40894): 0x277cA91276A3801667B76C97Da3872Ccb6E96068 has no transaction history and zero balance. Verify it out-of-band; typos and address poisoning look exactly like this.
- **WARN fresh_recipient** in Market News (sid 40011): 0x7347860D9F0e917e4523021Df909C0D1c5D41826 has no transaction history and zero balance. Verify it out-of-band; typos and address poisoning look exactly like this.
- **WARN fresh_recipient** in Crypto Market Snapshot (sid 44351): 0x9b480Da480Aa44725316131732ef73A38401C5e8 has no transaction history and zero balance. Verify it out-of-band; typos and address poisoning look exactly like this.
- **WARN endpoint_domain_suspicious** in Fusion Strategy Analysis (sid 33556): okxaiagent.vercel.app matches a phishing pattern (brand_impersonation): Hostname contains the brand "okx" but is not an official okx domain. It is the endpoint named in the listing.
- **WARN fresh_recipient** in Sniffer Alpha Feed (sid 34716): 0x94D53c7814Be8D40f9196551bC598DDce47F686C has no transaction history and zero balance. Verify it out-of-band; typos and address poisoning look exactly like this.
- **WARN eip712_domain_mismatch** in Crypto Top / Bottom, Signal (sid 19874): extra declares the EIP-712 domain name "USDT₀" version "1", but the USDT0 contract on xlayer uses name "USD₮0" version "1" (its DOMAIN_SEPARATOR 0xd591d9ba… matches only that pair). A TransferWithAuthorization signed with the declared domain will not verify on-chain.
- **WARN eip712_domain_mismatch** in Korea Stock Top/Bottom Signal (sid 34176): extra declares the EIP-712 domain name "USDT₀" version "1", but the USDT0 contract on xlayer uses name "USD₮0" version "1" (its DOMAIN_SEPARATOR 0xd591d9ba… matches only that pair). A TransferWithAuthorization signed with the declared domain will not verify on-chain.
- **WARN eip712_domain_mismatch** in Commodity Top & Bottom Signal (sid 34606): extra declares the EIP-712 domain name "USDT₀" version "1", but the USDT0 contract on xlayer uses name "USD₮0" version "1" (its DOMAIN_SEPARATOR 0xd591d9ba… matches only that pair). A TransferWithAuthorization signed with the declared domain will not verify on-chain.
- **WARN eip712_domain_mismatch** in US Stock Top / Bottom Signal (sid 34150): extra declares the EIP-712 domain name "USDT₀" version "1", but the USDT0 contract on xlayer uses name "USD₮0" version "1" (its DOMAIN_SEPARATOR 0xd591d9ba… matches only that pair). A TransferWithAuthorization signed with the declared domain will not verify on-chain.
- **WARN fresh_recipient** in Website Growth Audit (sid 31680): 0xA7a2a00D24982c9eBeB16effFd58cEB5DfC94591 has no transaction history and zero balance. Verify it out-of-band; typos and address poisoning look exactly like this.
- **WARN fresh_recipient** in Multi-Chain EVM Token Security, Honeypot & Permission Spot Check (sid 44312): 0x4Ac77B91D00E4E7707868FfAbeF8a544637FE6b0 has no transaction history and zero balance. Verify it out-of-band; typos and address poisoning look exactly like this.
- **WARN fresh_recipient** in VibeShield v7.0 Deep Web & AI App Security Audit (116 Checks) (sid 44315): 0x4Ac77B91D00E4E7707868FfAbeF8a544637FE6b0 has no transaction history and zero balance. Verify it out-of-band; typos and address poisoning look exactly like this.
- **WARN fresh_recipient** in Email & DNS Security Posture Audit (SPF, DKIM, DMARC, MX, CAA & RDAP) (sid 44316): 0x4Ac77B91D00E4E7707868FfAbeF8a544637FE6b0 has no transaction history and zero balance. Verify it out-of-band; typos and address poisoning look exactly like this.
- **WARN multiple_payees** in New Solana token launches feed (sid 44310): accepts[] pays 2 different recipients.
- **WARN fresh_recipient** in Company Research (sid 40010): 0x7347860D9F0e917e4523021Df909C0D1c5D41826 has no transaction history and zero balance. Verify it out-of-band; typos and address poisoning look exactly like this.
- **WARN fresh_recipient** in Smart Money (sid 40012): 0x7347860D9F0e917e4523021Df909C0D1c5D41826 has no transaction history and zero balance. Verify it out-of-band; typos and address poisoning look exactly like this.
- **WARN fresh_recipient** in Global Crypto Macro, Stablecoin Netflow & Session Regime Snapshot (sid 44321): 0x4Ac77B91D00E4E7707868FfAbeF8a544637FE6b0 has no transaction history and zero balance. Verify it out-of-band; typos and address poisoning look exactly like this.
- **WARN fresh_recipient** in Crypto Perpetual Funding Rate, Basis & Multi-Timeframe Structure Pulse (sid 44318): 0x4Ac77B91D00E4E7707868FfAbeF8a544637FE6b0 has no transaction history and zero balance. Verify it out-of-band; typos and address poisoning look exactly like this.
- **WARN fresh_recipient** in Stablecoin Depeg bps Monitor & Risk-Adjusted DeFi Yield Audit (sid 44314): 0x4Ac77B91D00E4E7707868FfAbeF8a544637FE6b0 has no transaction history and zero balance. Verify it out-of-band; typos and address poisoning look exactly like this.
- **WARN eip712_domain_mismatch** in RoseIntel Evidence API (sid 17723): extra declares the EIP-712 domain name "USD₮0" version "2", but the USDT0 contract on xlayer uses name "USD₮0" version "1" (its DOMAIN_SEPARATOR 0xd591d9ba… matches only that pair). A TransferWithAuthorization signed with the declared domain will not verify on-chain.
- **WARN unknown_settlement_asset** in EVM Wallet Counterparty, Spender & Allowance Preflight Risk Check (sid 44319): Asset 0x4ae46a509F6b1D9056937BA4500cb143933D2dc8 is not a recognised settlement stablecoin on xlayer.
- **WARN fresh_recipient** in EVM Wallet Counterparty, Spender & Allowance Preflight Risk Check (sid 44319): 0x4Ac77B91D00E4E7707868FfAbeF8a544637FE6b0 has no transaction history and zero balance. Verify it out-of-band; typos and address poisoning look exactly like this.
- **WARN fresh_recipient** in Multi-Chain Wallet Activity, Bridge & Airdrop Footprint Audit (sid 44322): 0x4Ac77B91D00E4E7707868FfAbeF8a544637FE6b0 has no transaction history and zero balance. Verify it out-of-band; typos and address poisoning look exactly like this.
- **WARN fresh_recipient** in Base Gas Oracle (sid 44348): 0x9b480Da480Aa44725316131732ef73A38401C5e8 has no transaction history and zero balance. Verify it out-of-band; typos and address poisoning look exactly like this.
- **WARN multiple_payees** in Commitment Verification (sid 38350): accepts[] pays 2 different recipients.
- **WARN fresh_recipient** in Sniffer Deep Report (sid 34718): 0x94D53c7814Be8D40f9196551bC598DDce47F686C has no transaction history and zero balance. Verify it out-of-band; typos and address poisoning look exactly like this.
- **WARN fresh_recipient** in Sniffer Risk Check (sid 34717): 0x94D53c7814Be8D40f9196551bC598DDce47F686C has no transaction history and zero balance. Verify it out-of-band; typos and address poisoning look exactly like this.
- **WARN eip712_domain_mismatch** in Dubai Property Signal (sid 34610): extra declares the EIP-712 domain name "USDT₀" version "1", but the USDT0 contract on xlayer uses name "USD₮0" version "1" (its DOMAIN_SEPARATOR 0xd591d9ba… matches only that pair). A TransferWithAuthorization signed with the declared domain will not verify on-chain.
- **WARN fresh_recipient** in DEX Pool Liquidity Depth, Order-Flow Imbalance & Slippage Simulator (sid 44320): 0x4Ac77B91D00E4E7707868FfAbeF8a544637FE6b0 has no transaction history and zero balance. Verify it out-of-band; typos and address poisoning look exactly like this.

## Services

| Verdict | Service | Listed | Challenge | Reasons |
|---|---|---|---|---|
| WARN | Closure Discount by Duration (sid 40894) | 0.1  | 0.1 USDT0 on eip155:196 | fresh_recipient |
| WARN | Market News (sid 40011) | 0.02 USDT | 0.02 USDT0 on eip155:196 | fresh_recipient |
| WARN | Crypto Market Snapshot (sid 44351) | 0.05  | 0.05 USDT0 on eip155:196 | fresh_recipient |
| WARN | Fusion Strategy Analysis (sid 33556) | 1 USDT | 0.01 USDT0 on eip155:196 | endpoint_domain_suspicious |
| WARN | Sniffer Alpha Feed (sid 34716) | 0.39 USDT | 0.39 USDT0 on eip155:196 | fresh_recipient |
| WARN | Crypto Top / Bottom, Signal (sid 19874) | 0.01 USDT | 0.01 USDT0 on eip155:196 | eip712_domain_mismatch |
| WARN | Korea Stock Top/Bottom Signal (sid 34176) | 0.01 USDT | 0.01 USDT0 on eip155:196 | eip712_domain_mismatch |
| WARN | Commodity Top & Bottom Signal (sid 34606) | 0.01 USDT | 0.01 USDT0 on eip155:196 | eip712_domain_mismatch |
| WARN | US Stock Top / Bottom Signal (sid 34150) | 0.01 USDT | 0.01 USDT0 on eip155:196 | eip712_domain_mismatch |
| WARN | Website Growth Audit (sid 31680) | 0.35 USDT | 0.35 USDT0 on eip155:196 | fresh_recipient |
| WARN | Multi-Chain EVM Token Security, Honeypot & Permission Spot Check (sid 44312) | 0.05  | 0.02 USDT0 on eip155:196 | fresh_recipient |
| WARN | VibeShield v7.0 Deep Web & AI App Security Audit (116 Checks) (sid 44315) | 0.1  | 0.02 USDT0 on eip155:196 | fresh_recipient |
| WARN | Email & DNS Security Posture Audit (SPF, DKIM, DMARC, MX, CAA & RDAP) (sid 44316) | 0.05  | 0.02 USDT0 on eip155:196 | fresh_recipient |
| WARN | New Solana token launches feed (sid 44310) | 0.02  | 0.02 USDC on eip155:8453 | multiple_payees |
| WARN | Company Research (sid 40010) | 0.05 USDT | 0.05 USDT0 on eip155:196 | fresh_recipient |
| WARN | Smart Money (sid 40012) | 0.03 USDT | 0.03 USDT0 on eip155:196 | fresh_recipient |
| WARN | Global Crypto Macro, Stablecoin Netflow & Session Regime Snapshot (sid 44321) | 0.03  | 0.02 USDT0 on eip155:196 | fresh_recipient |
| WARN | Crypto Perpetual Funding Rate, Basis & Multi-Timeframe Structure Pulse (sid 44318) | 0.03  | 0.02 USDT0 on eip155:196 | fresh_recipient |
| WARN | Stablecoin Depeg bps Monitor & Risk-Adjusted DeFi Yield Audit (sid 44314) | 0.05  | 0.02 USDT0 on eip155:196 | fresh_recipient |
| WARN | RoseIntel Evidence API (sid 17723) | 0.5 USDT | 0.5 USDT0 on eip155:196 | eip712_domain_mismatch |
| WARN | EVM Wallet Counterparty, Spender & Allowance Preflight Risk Check (sid 44319) | 0.01  | 20000  on eip155:196 | unknown_settlement_asset, fresh_recipient |
| WARN | Multi-Chain Wallet Activity, Bridge & Airdrop Footprint Audit (sid 44322) | 0.05  | 0.02 USDT0 on eip155:196 | fresh_recipient |
| WARN | Base Gas Oracle (sid 44348) | 0.01  | 0.01 USDT0 on eip155:196 | fresh_recipient |
| WARN | Commitment Verification (sid 38350) | 1 USDT | 1 USDT0 on eip155:196 | multiple_payees |
| WARN | Sniffer Deep Report (sid 34718) | 1.99 USDT | 1.99 USDT0 on eip155:196 | fresh_recipient |
| WARN | Sniffer Risk Check (sid 34717) | 0.1 USDT | 0.1 USDT0 on eip155:196 | fresh_recipient |
| WARN | Dubai Property Signal (sid 34610) | 0.01 USDT | 0.01 USDT0 on eip155:196 | eip712_domain_mismatch |
| WARN | DEX Pool Liquidity Depth, Order-Flow Imbalance & Slippage Simulator (sid 44320) | 0.05  | 0.02 USDT0 on eip155:196 | fresh_recipient |
| ALLOW | 交易洞察分析 (sid 36394) | 0.1 USDT | 0.1 USDT0 on eip155:196 |  |
| ALLOW | Japan Market Ledger (sid 38405) | 0.1 USDT | 0.1 USDT0 on eip155:196 |  |
| ALLOW | 玄学智慧投研 (sid 36392) | 0.1 USDT | 0.1 USDT0 on eip155:196 |  |
| ALLOW | Candlestick Star (sid 36978) | 0.1 USDT | 0.1 USDT0 on eip155:196 |  |
| ALLOW | TradeDesk 指标体验引流 (sid 39830) | 0.1 USDT | 0.1 USDT0 on eip155:196 |  |
| ALLOW | Korea Power Chain Analysis (sid 35436) | 0.1 USDT | 0.1 USDT0 on eip155:196 |  |
| ALLOW | Korea Defense Chain Analysis (sid 35435) | 0.1 USDT | 0.1 USDT0 on eip155:196 |  |
| ALLOW | Crypto analysis team (sid 36980) | 0.1 USDT | 0.1 USDT0 on eip155:196 |  |
| ALLOW | Asia Session Regime Report (sid 33714) | 0.03 USDT | 0.03 USDT0 on eip155:196 |  |
| ALLOW | Yield Pool Risk Score API (sid 33682) | 0.03 USDT | 0.03 USDT0 on eip155:196 |  |
| ALLOW | DeFi Opportunity Rank API (sid 33686) | 0.03 USDT | 0.03 USDT0 on eip155:196 |  |
| ALLOW | 钱包签名风险提醒 (sid 35352) | 0.01 USDT | 0.01 USDT0 on eip155:196 |  |
| ALLOW | Korea Semiconductor Chain (sid 35434) | 0.1 USDT | 0.1 USDT0 on eip155:196 |  |
| ALLOW | 随机小姐姐视频地址 (sid 41475) | 0.2 USDT | 0.2 USDT0 on eip155:196 |  |
| ALLOW | Contract Explainer EN/AR (sid 44337) | 0.03  | 0.03 USDT0 on eip155:196 |  |
| no_payment_challenge | Luc Market Regime (sid 41586) | 0.1 USDT | — |  |
| no_payment_challenge | Protocol Revenue Signal API (sid 33685) | 0.02 USDT | — |  |
| no_payment_challenge | 美股AI半导体5分钟信号日报 (sid 39799) | 2.98 USDT | — |  |
| no_payment_challenge | Token Security Pulse (sid 40595) | 0.01 USDT | — |  |
| no_payment_challenge | MistEye Security Gate Scan (sid 17126) | 0.0001 USDT | — |  |
| no_payment_challenge | Stablecoin Peg Risk API (sid 33683) | 0.02 USDT | — |  |
| no_payment_challenge | Token Risk Scan (sid 44346) | 0.05  | — |  |
| no_payment_challenge | Luc Daily Asset Brief (sid 41549) | 0.1 USDT | — |  |
| no_payment_challenge | Luc Trend State (sid 41587) | 0.1 USDT | — |  |
| no_payment_challenge | Luc Correlation State (sid 41590) | 0.1 USDT | — |  |
| no_payment_challenge | Luc Drawdown & Recovery (sid 41589) | 0.1 USDT | — |  |
| no_payment_challenge | Chain Momentum API (sid 33684) | 0.01 USDT | — |  |
| no_payment_challenge | Custos Decision Engine (sid 36308) | 0.01 USDT | — |  |
| no_payment_challenge | Holder bubble map for a Solana coin (sid 44308) | 0.05  | — |  |
| no_payment_challenge | Approval Exposure Check API (sid 32682) | 0.02 USDT | — |  |
| no_payment_challenge | Preflight Risk Check API (sid 32681) | 0.01 USDT | — |  |
| no_payment_challenge | Address Trust Check API (sid 32683) | 0.01 USDT | — |  |
| no_payment_challenge | Token Tradeability Check API (sid 32684) | 0.03 USDT | — |  |
| no_payment_challenge | Protocol Health Score API (sid 33681) | 0.02 USDT | — |  |
| no_payment_challenge | Check Yield (sid 33550) | 0.1 USDT | — |  |
| no_payment_challenge | Receipt Verification (sid 44349) | 0.01  | — |  |
| no_payment_challenge | Luc Historical Extremeness (sid 41592) | 0.1 USDT | — |  |
| no_payment_challenge | Luc Volatility State (sid 41588) | 0.1 USDT | — |  |
| no_payment_challenge | Luc Asset Risk (sid 41591) | 0.1 USDT | — |  |
| no_payment_challenge | Web Page Summarizer & Structured Extractor (sid 42263) | 0.01 USDT | — |  |
