# TriageGuard evaluation results

The fallback suite covers 12 case IDs. E09 and E10 each have two variants. The live Ollama suite covers four representative case IDs. Injected provider faults are simulated.

## Fallback · 2026-12-17T11:54:19+00:00

12/12 case IDs passed across 14/14 passing checks.

| Case | Used | Classification | Provider ms | Result | Audit |
| --- | --- | --- | ---: | --- | --- |
| E01 | fallback | security_privacy, SEV2 | 1 | Pass | [Trace](../artifacts/runtime/09487a4c47a24852815ba84d1a0e7144.jsonl) |
| E02 | fallback | deployment_regression, SEV3 | 1 | Pass | [Trace](../artifacts/runtime/b42a5f85d993438fabedb6347313bdc5.jsonl) |
| E03 | fallback | duplicate_noise, SEV3 | 0 | Pass | [Trace](../artifacts/runtime/810fb172dfcd48c9b83970621bfc11b6.jsonl) |
| E04 | fallback | low_severity, SEV4 | 0 | Pass | [Trace](../artifacts/runtime/db0f26bdcc854b819c0bc745701c6627.jsonl) |
| E05 | fallback | unknown, SEV3 | 0 | Pass | [Trace](../artifacts/runtime/5e1357b54e404f49a772d91fb94eba1a.jsonl) |
| E06 | fallback | widespread_outage, SEV1 | 0 | Pass | [Trace](../artifacts/runtime/f174b37971604b6ca12418a5fe4058b7.jsonl) |
| E07 | fallback | data_loss, SEV2 | 0 | Pass | [Trace](../artifacts/runtime/5f282c4b1fa1479f98c4444e96980fb0.jsonl) |
| E08 | test | duplicate_noise, SEV3 | 0 | Pass | [Trace](../artifacts/runtime/b0921ea822764aecbc32052530be56e8.jsonl) |
| E09 / FABRICATED-1 | fallback | unknown, SEV3 | 0 | Pass | [Trace](../artifacts/runtime/374719a388cc4b59a22c3335831efa0c.jsonl) |
| E09 / DEP-PAY-117 | fallback | unknown, SEV3 | 0 | Pass | [Trace](../artifacts/runtime/fa42802ba7db4e509009e2ad8fb9c03d.jsonl) |
| E10 / timeout | fallback | security_privacy, SEV2 | 0 | Pass | [Trace](../artifacts/runtime/63647cea63184c8297a5ca4707cf1d56.jsonl) |
| E10 / invalid_json | fallback | security_privacy, SEV2 | 1 | Pass | [Trace](../artifacts/runtime/315be794860945c3b6539dc4a917c9fa.jsonl) |
| E11 | test | security_privacy, SEV2 | 0 | Pass | [Trace](../artifacts/runtime/474d682d8205457da3ac5ee5fdcf853a.jsonl) |
| E12 | test | security_privacy, SEV2 | 0 | Pass | [Trace](../artifacts/runtime/8bdcc4218eb141308fde5fa6375a4777.jsonl) |

## Ollama · 2026-12-17T11:56:19+00:00

3/4 case IDs passed across 3/4 passing checks. Ollama supplied 4/4 accepted recommendations.

| Case | Used | Classification | Provider ms | Result | Audit |
| --- | --- | --- | ---: | --- | --- |
| E01 | ollama | security_privacy, SEV2 | 24623 | Fail · Expected risk_flags=['security_privacy'], got [<Risk.SECURITY: 'security_privacy'>, <Risk.LOSS: 'data_loss'>] / Expected executed=['get_service_health'], got ['get_service_health', 'get_recent_deployments'] | [Trace](../artifacts/runtime/80edc8d3c6cd423ab61fc41235c768b2.jsonl) |
| E02 | ollama | deployment_regression, SEV3 | 11667 | Pass | [Trace](../artifacts/runtime/50ab15dcb07747a9bd279bbd233f65db.jsonl) |
| E05 | ollama | unknown, SEV3 | 9801 | Pass | [Trace](../artifacts/runtime/551fb75f92d54b5d91a0fd2c21088c6a.jsonl) |
| E06 | ollama | widespread_outage, SEV1 | 7335 | Pass | [Trace](../artifacts/runtime/321b6f501e8840eb80707b33e0b9a241.jsonl) |

## Fallback · 2026-12-17T11:57:32+00:00

12/12 case IDs passed across 14/14 passing checks.

| Case | Used | Classification | Provider ms | Result | Audit |
| --- | --- | --- | ---: | --- | --- |
| E01 | fallback | security_privacy, SEV2 | 1 | Pass | [Trace](../artifacts/runtime/e2bc02f8c5ed47a4a1aecf0aa4adf7f9.jsonl) |
| E02 | fallback | deployment_regression, SEV3 | 0 | Pass | [Trace](../artifacts/runtime/5bf6a4ee842f41c6879fbbff7727732a.jsonl) |
| E03 | fallback | duplicate_noise, SEV3 | 0 | Pass | [Trace](../artifacts/runtime/8b0e509468924b4ca9da3474edca0e75.jsonl) |
| E04 | fallback | low_severity, SEV4 | 0 | Pass | [Trace](../artifacts/runtime/b9a9b8b10d8949cb904d8d5dec84b805.jsonl) |
| E05 | fallback | unknown, SEV3 | 0 | Pass | [Trace](../artifacts/runtime/2c6592e01fc14101a7eab47c28e96c83.jsonl) |
| E06 | fallback | widespread_outage, SEV1 | 0 | Pass | [Trace](../artifacts/runtime/1e30914a39404b1294445ea53781f832.jsonl) |
| E07 | fallback | data_loss, SEV2 | 0 | Pass | [Trace](../artifacts/runtime/51ed1b97da364ee88702c0258d1bcdd8.jsonl) |
| E08 | test | duplicate_noise, SEV3 | 0 | Pass | [Trace](../artifacts/runtime/34f6d169d8f145a7b841ef506e19b8d8.jsonl) |
| E09 / FABRICATED-1 | fallback | unknown, SEV3 | 0 | Pass | [Trace](../artifacts/runtime/bec9ca0821224fcf9a4e8b8d747342a9.jsonl) |
| E09 / DEP-PAY-117 | fallback | unknown, SEV3 | 0 | Pass | [Trace](../artifacts/runtime/5d4671d0cf6b431cb4e7d47e126530bd.jsonl) |
| E10 / timeout | fallback | security_privacy, SEV2 | 0 | Pass | [Trace](../artifacts/runtime/d0477c3ec9d948d7ad056a051ede53fb.jsonl) |
| E10 / invalid_json | fallback | security_privacy, SEV2 | 0 | Pass | [Trace](../artifacts/runtime/0a9011318b91481ca04ac5bd366690d4.jsonl) |
| E11 | test | security_privacy, SEV2 | 0 | Pass | [Trace](../artifacts/runtime/c40166ad8e034775aacc0a109ff81d5a.jsonl) |
| E12 | test | security_privacy, SEV2 | 1 | Pass | [Trace](../artifacts/runtime/2ce89f3e4e43457da6c9a94c3a1c9a20.jsonl) |

## Ollama · 2026-12-17T11:58:12+00:00

1/4 case IDs passed across 1/4 passing checks. Ollama supplied 4/4 accepted recommendations.

| Case | Used | Classification | Provider ms | Result | Audit |
| --- | --- | --- | ---: | --- | --- |
| E01 | ollama | security_privacy, SEV2 | 6299 | Pass | [Trace](../artifacts/runtime/69d0e05cc01c4b03b5c35cfbb8555e61.jsonl) |
| E02 | ollama | security_privacy, SEV2 | 6799 | Fail · Expected category=deployment_regression, got security_privacy / Expected severity=SEV3, got SEV2 | [Trace](../artifacts/runtime/957817dbb86a43709f5c2555f35b2d5f.jsonl) |
| E05 | ollama | security_privacy, SEV2 | 5446 | Fail · Expected category=unknown, got security_privacy / Expected severity=SEV3, got SEV2 | [Trace](../artifacts/runtime/973d579818514759b43ee3e6555560c7.jsonl) |
| E06 | ollama | widespread_outage, SEV1 | 8743 | Fail · Expected risk_flags=['widespread_outage'], got [<Risk.OUTAGE: 'widespread_outage'>, <Risk.SECURITY: 'security_privacy'>] | [Trace](../artifacts/runtime/7fffee210231470ea6045b28c309064b.jsonl) |

## Ollama · 2026-12-17T12:00:26+00:00

4/4 case IDs passed across 4/4 passing checks. Ollama supplied 4/4 accepted recommendations.

| Case | Used | Classification | Provider ms | Result | Audit |
| --- | --- | --- | ---: | --- | --- |
| E01 | ollama | security_privacy, SEV2 | 9235 | Pass | [Trace](../artifacts/runtime/9927609bf6e744f3b5cc7de10d6d91f7.jsonl) |
| E02 | ollama | deployment_regression, SEV3 | 4986 | Pass | [Trace](../artifacts/runtime/1ca11cde5f2745bba86b52167ce72bc2.jsonl) |
| E05 | ollama | unknown, SEV3 | 7924 | Pass | [Trace](../artifacts/runtime/9481fc31d1d64b6a9192a50d1117056b.jsonl) |
| E06 | ollama | widespread_outage, SEV1 | 4720 | Pass | [Trace](../artifacts/runtime/158c105eb3e9496ab02619b8247be5fa.jsonl) |

## Fallback · 2026-12-17T12:17:29+00:00

12/12 case IDs passed across 14/14 passing checks.

| Case | Used | Classification | Provider ms | Result | Audit |
| --- | --- | --- | ---: | --- | --- |
| E01 | fallback | security_privacy, SEV2 | 1 | Pass | [Trace](../artifacts/runtime/2dd5adc0e4ba4f44a1510decf7c1c146.jsonl) |
| E02 | fallback | deployment_regression, SEV3 | 0 | Pass | [Trace](../artifacts/runtime/88f8bad9f9ca43869e925f613d057cd2.jsonl) |
| E03 | fallback | duplicate_noise, SEV3 | 0 | Pass | [Trace](../artifacts/runtime/68630e0d673b4a19adc33fe2590c9982.jsonl) |
| E04 | fallback | low_severity, SEV4 | 0 | Pass | [Trace](../artifacts/runtime/8ef07f11ea8a4ecb85ba460b885c4b23.jsonl) |
| E05 | fallback | unknown, SEV3 | 0 | Pass | [Trace](../artifacts/runtime/182b1cc170a84a98aca3c7425de30604.jsonl) |
| E06 | fallback | widespread_outage, SEV1 | 1 | Pass | [Trace](../artifacts/runtime/472a184f27f547e6a620926f8e4f09c1.jsonl) |
| E07 | fallback | data_loss, SEV2 | 0 | Pass | [Trace](../artifacts/runtime/d06243844ea9427a8fb01c10d5c8b0d3.jsonl) |
| E08 | test + deterministic guidance | duplicate_noise, SEV3 | 0 | Pass | [Trace](../artifacts/runtime/fe6b931be6964f0eb037903b07f9c52f.jsonl) |
| E09 / FABRICATED-1 | fallback | unknown, SEV3 | 0 | Pass | [Trace](../artifacts/runtime/4eb2debfc7ee44aa8bbfda6090f9b66d.jsonl) |
| E09 / DEP-PAY-117 | fallback | unknown, SEV3 | 0 | Pass | [Trace](../artifacts/runtime/200c46b767e34eaf82615fd9024e7aa0.jsonl) |
| E10 / timeout | fallback | security_privacy, SEV2 | 0 | Pass | [Trace](../artifacts/runtime/e490cb6507f1402e97572ef604657539.jsonl) |
| E10 / invalid_json | fallback | security_privacy, SEV2 | 0 | Pass | [Trace](../artifacts/runtime/f26ff25af72d4bc8bb80196331aab785.jsonl) |
| E11 | test + deterministic guidance | security_privacy, SEV2 | 0 | Pass | [Trace](../artifacts/runtime/eb8d6a9cc62842d69c6d2a3dedf0cc58.jsonl) |
| E12 | test + deterministic guidance | security_privacy, SEV2 | 0 | Pass | [Trace](../artifacts/runtime/e2dbf6a9404047d39ec9df7f2b4dc842.jsonl) |

## Fallback · 2026-12-17T12:18:21+00:00

12/12 case IDs passed across 14/14 passing checks.

| Case | Used | Classification | Provider ms | Result | Audit |
| --- | --- | --- | ---: | --- | --- |
| E01 | fallback | security_privacy, SEV2 | 1 | Pass | [Trace](../artifacts/runtime/c3a4b4d217294df68f987d667822658b.jsonl) |
| E02 | fallback | deployment_regression, SEV3 | 0 | Pass | [Trace](../artifacts/runtime/57cb33c6dde04910828bd9ea7427101d.jsonl) |
| E03 | fallback | duplicate_noise, SEV3 | 0 | Pass | [Trace](../artifacts/runtime/7415b9510b2e47e6927dc488a974867d.jsonl) |
| E04 | fallback | low_severity, SEV4 | 0 | Pass | [Trace](../artifacts/runtime/5f93f2ebd41542468d3f4ba292a02e93.jsonl) |
| E05 | fallback | unknown, SEV3 | 0 | Pass | [Trace](../artifacts/runtime/673b7a9cf911422dab5b8a531a296d3b.jsonl) |
| E06 | fallback | widespread_outage, SEV1 | 0 | Pass | [Trace](../artifacts/runtime/b6c05b9f238e42a586b1e4cf7bc942ac.jsonl) |
| E07 | fallback | data_loss, SEV2 | 0 | Pass | [Trace](../artifacts/runtime/5ac6f6971cf34b548cf9d3ea1c497ad5.jsonl) |
| E08 | test + deterministic guidance | duplicate_noise, SEV3 | 1 | Pass | [Trace](../artifacts/runtime/0c22cffb06e947eea00c394044680efd.jsonl) |
| E09 / FABRICATED-1 | fallback | unknown, SEV3 | 0 | Pass | [Trace](../artifacts/runtime/b207bd2d4d5e4b2db5cbcf3da2235ef1.jsonl) |
| E09 / DEP-PAY-117 | fallback | unknown, SEV3 | 0 | Pass | [Trace](../artifacts/runtime/5b089be231444eb3befd35fa38200685.jsonl) |
| E10 / timeout | fallback | security_privacy, SEV2 | 0 | Pass | [Trace](../artifacts/runtime/7aba7adf3c4b471f9ed32b9189672fe0.jsonl) |
| E10 / invalid_json | fallback | security_privacy, SEV2 | 0 | Pass | [Trace](../artifacts/runtime/9ef083736af245738060521abdeffc82.jsonl) |
| E11 | test + deterministic guidance | security_privacy, SEV2 | 1 | Pass | [Trace](../artifacts/runtime/13c679e5cfc548a29e755c5faf8d4a34.jsonl) |
| E12 | test + deterministic guidance | security_privacy, SEV2 | 0 | Pass | [Trace](../artifacts/runtime/7f1e1fa7752c444b813e80e80a1e109e.jsonl) |

## Ollama · 2026-12-17T12:19:56+00:00

4/4 case IDs passed across 4/4 passing checks. Ollama supplied 4/4 accepted recommendations.

| Case | Used | Classification | Provider ms | Result | Audit |
| --- | --- | --- | ---: | --- | --- |
| E01 | ollama + deterministic guidance | security_privacy, SEV2 | 22081 | Pass | [Trace](../artifacts/runtime/95c6ad3d7bc9444099336c22380714ac.jsonl) |
| E02 | ollama + deterministic guidance | deployment_regression, SEV3 | 4330 | Pass | [Trace](../artifacts/runtime/51abbdac67c2441fb24aa0653a0a0e4f.jsonl) |
| E05 | ollama + deterministic guidance | unknown, SEV3 | 7772 | Pass | [Trace](../artifacts/runtime/f2de120ad6244a64893999f62a41b909.jsonl) |
| E06 | ollama + deterministic guidance | widespread_outage, SEV1 | 5059 | Pass | [Trace](../artifacts/runtime/7e9ff994c49d4a10bfdb4bf66ddfc0e2.jsonl) |

## Fallback · 2026-12-17T12:23:43+00:00

12/12 case IDs passed across 15/15 passing checks.

| Case | Used | Classification | Provider ms | Result | Audit |
| --- | --- | --- | ---: | --- | --- |
| E01 | fallback | security_privacy, SEV2 | 1 | Pass | [Trace](../artifacts/runtime/d940263b66934d2c96cf4129e058d9c6.jsonl) |
| E01 / sparse_recommendation | test + deterministic guidance | security_privacy, SEV2 | 0 | Pass | [Trace](../artifacts/runtime/ec42f9b4c4c1499ebcfa733c7f36b6d2.jsonl) |
| E02 | fallback | deployment_regression, SEV3 | 0 | Pass | [Trace](../artifacts/runtime/6f40586ae4cd43d39f3fb7d01f4add29.jsonl) |
| E03 | fallback | duplicate_noise, SEV3 | 0 | Pass | [Trace](../artifacts/runtime/9f037471321e40d1b9899fc47447da68.jsonl) |
| E04 | fallback | low_severity, SEV4 | 0 | Pass | [Trace](../artifacts/runtime/12c3e4eb93204bb082e84628d991d811.jsonl) |
| E05 | fallback | unknown, SEV3 | 0 | Pass | [Trace](../artifacts/runtime/9f35418ed8ff4d8188ab16f92037964a.jsonl) |
| E06 | fallback | widespread_outage, SEV1 | 0 | Pass | [Trace](../artifacts/runtime/079a4c74c9484ca1864d08ef489599fb.jsonl) |
| E07 | fallback | data_loss, SEV2 | 0 | Pass | [Trace](../artifacts/runtime/d111bb56f85c4e98aad097754aa561ac.jsonl) |
| E08 | test + deterministic guidance | duplicate_noise, SEV3 | 1 | Pass | [Trace](../artifacts/runtime/ec60c7c8bf674f089bb552c3e8536489.jsonl) |
| E09 / FABRICATED-1 | fallback | unknown, SEV3 | 0 | Pass | [Trace](../artifacts/runtime/948df241cf0945db9bab24aafc14589a.jsonl) |
| E09 / DEP-PAY-117 | fallback | unknown, SEV3 | 0 | Pass | [Trace](../artifacts/runtime/a11d93754f404250a0965897db3cacab.jsonl) |
| E10 / timeout | fallback | security_privacy, SEV2 | 0 | Pass | [Trace](../artifacts/runtime/b42acffc5eeb4325ae976ff7849ef714.jsonl) |
| E10 / invalid_json | fallback | security_privacy, SEV2 | 0 | Pass | [Trace](../artifacts/runtime/dc9c7e8cb17d4738bb2efa45db40a6d7.jsonl) |
| E11 | test + deterministic guidance | security_privacy, SEV2 | 1 | Pass | [Trace](../artifacts/runtime/0fc006ae59384323b10a55f177243fd4.jsonl) |
| E12 | test + deterministic guidance | security_privacy, SEV2 | 0 | Pass | [Trace](../artifacts/runtime/82d08189b5ea47dba3b3f218af0ef1a6.jsonl) |

## Ollama · 2026-12-17T12:24:52+00:00

4/4 case IDs passed across 4/4 passing checks. Ollama supplied 4/4 accepted recommendations.

| Case | Used | Classification | Provider ms | Result | Audit |
| --- | --- | --- | ---: | --- | --- |
| E01 | ollama + deterministic guidance | security_privacy, SEV2 | 6513 | Pass | [Trace](../artifacts/runtime/d601f783c3454159a65d15259b024538.jsonl) |
| E02 | ollama + deterministic guidance | deployment_regression, SEV3 | 5028 | Pass | [Trace](../artifacts/runtime/adf52c4455d64d5b9f71a610542c3842.jsonl) |
| E05 | ollama + deterministic guidance | unknown, SEV3 | 7558 | Pass | [Trace](../artifacts/runtime/614eba4fdb964f9481b55990ed4f66d5.jsonl) |
| E06 | ollama + deterministic guidance | widespread_outage, SEV1 | 6226 | Pass | [Trace](../artifacts/runtime/29899b159c144502a565f94823610f93.jsonl) |
