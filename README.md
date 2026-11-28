# 教学联络邮件的本机演练
`python3 -m lab.peers` 启动受保护的策略和收信演练端，打印本地端口和本次演练的 CA 文件。服务绑定到 IPv4 回环地址，退出时清理证书和临时文件。所有域名都属于 `.test`，资料中的地址不能投递到外网。需要 Python 3.11 和 OpenSSL 3。
`fixtures/peers.json` 包含实验端行为配置，`fixtures/submissions.json` 是发信台给出的通知草稿和信封。域目录、策略正文、临时凭据以及收件查询的具体格式见 [本地对接契约](lab/protocol.md)。
`python3 -m unittest discover -s tests -v` 核对策略与收件端的本地交互。`python3 -m compileall -q lab tests` 可检查 Python 模块。
