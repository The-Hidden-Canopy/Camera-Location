# Camera-Location

[English](README.md) · [简体中文](README.zh-CN.md) · [日本語](README.ja.md) · [Français](README.fr.md)

### English overview

Camera-Location is a local inventory tool for authorized infrastructure. It helps operators document cameras and related equipment while keeping observed information, verified identity, and authorization separate.

### 简体中文

Camera-Location 是一款用于已获授权基础设施的本地资产盘点工具。它帮助运维人员记录摄像头及相关设备，并区分观测信息、已核实的设备身份和授权状态。

### 日本語

Camera-Location は、管理権限のあるインフラ設備を対象にしたローカル台帳ツールです。カメラや関連機器の記録を支援し、観測した情報、確認済みの機器の識別情報、操作の許可を区別します。

### Français

Camera-Location est un outil d’inventaire local destiné aux infrastructures que l’opérateur est autorisé à gérer. Il aide à documenter les caméras et les équipements associés, en distinguant les observations, l’identité vérifiée et les autorisations.

Camera-Location is The Hidden Canopy's local physical-infrastructure discovery
and location utility. It helps identify network-visible cameras, NVRs, radios,
switches, edge hosts, and legacy devices while preserving the difference
between declared, observed, verified, and authorized state.

## License and project commitments

Camera-Location is released under the Apache License, Version 2.0 -- see
[LICENSE](LICENSE). The project follows the
[Open Canopy Contract](OPEN_CANOPY_CONTRACT.md).

## Public Hub

- [Camera-Location overview](https://thehiddencanopy.com/camera-location.html)
- [Camera-Location release notes](https://thehiddencanopy.com/updates.html#release-notes)
- [Support Camera-Location](https://thehiddencanopy.com/flight-deck.html#support)

## Boundaries

- Discovery creates evidence, not trust.
- A device seen on the network is not automatically a trusted device.
- Discovery is not authorization.
- An IP address is not a durable identity.

Read [PROJECT_INTENT.md](PROJECT_INTENT.md) and
[PUBLIC_CHANGE_BOUNDARY.md](PUBLIC_CHANGE_BOUNDARY.md) before changing
discovery or remediation behavior.
