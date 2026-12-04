# ORG-1 pre-registration

Frozen before the first row was scored.

- Evolution: ORG-1
- Status: AGI: NOT ESTABLISHED · RSI: EXPERIMENTAL

## Thresholds

- `min_gain_dev` = 0.05
- `min_gain_verify` = 0.05
- `max_regression` = 0.02
- `alpha` = 0.05
- `dev_rows` = 220
- `verify_rows` = 180
- `holdout_rows` = 160

## Hypotheses

- **H1_discovery_and_inheritance**: >=2 capabilities admitted by gates, each with dev and verification gains
- **H2_composition**: the inherited stack beats every individual component on the compose family by >=2pp
- **H3_transfer**: the inherited stack beats the seed by >=10pp on the unseen mixed family, both salts
- **H4_RSI1**: holdout mean accuracy is non-decreasing across G0..G3 and G3-G0 >= 5pp
- **H5_RSI2**: the value-of-information policy finds a verified capability in fewer candidate measurements than the fixed policy
- **H6_RSI3**: a gate-aware policy v2 finds a verified capability in <= the measurements of the winning v1 policy
- **H7_continuity**: after a registry restart, mechanisms and chain are identical and accuracy replays
- **H8_activation**: the inherited capability is applied only through MCPGate+JIT; all four negative controls refuse

## Salt commitments

- verify: `33c0027dbd73523fb68a23d4da65b47699f943e8acaab43b25a0a37096ee4b0e`
- primary: `0761abf2419b6a71661ca70901fa7412b16a522c1ed82ae83a558213c2b7a4b4`
- replication: `99b43f0a7322392fcb6a32efc30e0bc7828d0974215481668901fb32cb714201`
