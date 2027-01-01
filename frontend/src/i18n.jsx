/* eslint-disable react-refresh/only-export-components */
import { createContext, useCallback, useContext, useEffect, useMemo, useState } from 'react'

export const THEME_STORAGE_KEY = 'miao.theme'
export const LOCALE_STORAGE_KEY = 'miao.locale'

const ZH = {
  'app.title': 'Miao 控制面板',
  'app.loading': '加载中…',
  'app.brand': 'Miao',

  'prefs.themeToLight': '切换到浅色',
  'prefs.themeToDark': '切换到深色',
  'prefs.langToEn': 'Switch to English',
  'prefs.langToZh': '切换到中文',
  'prefs.zh': '中',
  'prefs.en': 'EN',
  'prefs.upgrade': '升级',
  'prefs.upgradePending': '待升级',
  'prefs.openCommit': '查看当前版本提交',
  'prefs.openLatestCommit': '查看待升级版本提交',
  'prefs.changePassword': '修改密码',
  'prefs.signOut': '退出登录',

  'mode.global': '全局代理',
  'mode.process': '进程代理',
  'mode.pool': '代理池',

  'status.running': '运行中',
  'status.stopped': '已停止',
  'status.initializing': '初始化中',
  'status.cacheConfig': '缓存配置',
  'status.generatedConfig': '最新配置',
  'status.pidUptime': 'PID: {pid} · 运行时长: {uptime}',
  'status.pidUptimeSource': 'PID: {pid} · 运行时长: {uptime} · {source}',
  'status.singbox': 'Sing-box {state}',
  'status.preparing': '正在准备配置并启动服务…',
  'status.waitStart': '等待启动服务',
  'status.viewConnections': '查看连接统计',
  'status.modeGroup': '代理模式',
  'status.stop': '停止服务',
  'status.start': '启动服务',
  'status.cancelStart': '取消启动',
  'status.startCancelled': '启动请求已取消',
  'status.interrupted': '已中断',
  'recovery.countdownSeconds': '{seconds} 秒后自动重启（第 {attempt}/{max} 次）',
  'recovery.countdownMinutes': '{minutes} 分钟后自动重启（第 {attempt}/{max} 次）',
  'recovery.startingAttempt': '正在准备配置并启动服务…（第 {attempt}/{max} 次）',
  'recovery.unexpected': '核心意外停止，代理暂时中断。',
  'recovery.startFailed': '核心启动失败，代理没有运行。',
  'recovery.modeDirect': '当前流量不经过代理，直接连接网络。',
  'recovery.modePool': '代理端口暂时不可用。',
  'recovery.signal9': '核心被系统强制结束，常见原因是内存不足。',
  'recovery.retryNow': '立即重试',
  'recovery.reason': '原因：{reason}',
  'recovery.gaveUp': '已自动重启 {max} 次仍未恢复，不再重试。',
  'recovery.startAfterFix': '处理后请点“启动服务”。',
  'recovery.recovered': '核心曾意外停止 {exits} 次，最近一次在 {time} 前，已自动恢复。',
  'recovery.unrecorded': '旧版本没有正确记录代理是否应当开启，升级后保持关闭；需要时请点“启动服务”。',
  'routing.onStart': '启动时自动适配系统网络',
  'routing.detecting': '正在检测并配置系统网络…',
  'routing.ready': '流量接管：已自动配置',
  'routing.diagnostics': '网络诊断',
  'routing.nftables': '防火墙接管',
  'routing.policy_route': '策略路由接管',
  'routing.effective': '当前：{mode}',
  'routing.dns': 'DNS：{message}',

  'autostart.label': '开机自动启动',
  'autostart.helpOff': '机器重启后自动打开 Miao 面板，并恢复代理上次的运行或停止状态。',
  'autostart.nextBoot': '下次开机生效，本次运行不受影响。',
  'autostart.stillRunning': '正在运行的 Miao 会继续运行。',
  'autostart.writable': '二进制文件或其目录可被其他用户修改，建议移到 /usr/local/bin 后重新安装。',
  'autostart.otherProgram': '开机时会启动另一个 Miao 或使用其他配置。关闭后可重新开启以使用当前设置。',
  'autostart.stepFailed': '更改开机自动启动失败。{message}',
  'autostart.code.AUTOSTART_EMBEDDED': 'Miao 正嵌入在 iVnc 中运行，宿主机负责启动管理。',
  'autostart.code.AUTOSTART_UNSUPPORTED_INIT': '无法识别 systemd 或 OpenWrt procd。OpenRC、容器等环境需要自行启动 Miao。',
  'autostart.code.AUTOSTART_INIT_CHECK_FAILED': '无法检查系统服务状态，请确认服务管理器正常运行后重试。',
  'autostart.code.AUTOSTART_FOREIGN_FILE': '{file} 由其他程序或用户管理。请先移除或重命名该文件，再开启自动启动。',
  'autostart.code.AUTOSTART_MODIFIED_FILE': '{file} 已被手工修改。请先移除或重命名该文件，再开启自动启动。',
  'autostart.code.AUTOSTART_LOADED_ELSEWHERE': 'systemd 已加载 {file}。请先移除或重命名该文件，再开启自动启动。',
  'autostart.code.AUTOSTART_MASKED_ELSEWHERE': 'systemd 已屏蔽 {file}。请先解除屏蔽，再开启自动启动。',
  'autostart.code.AUTOSTART_EXTERNAL_START': '{file} 已经会在开机时启动此 Miao。',
  'autostart.code.AUTOSTART_VOLATILE_BINARY': '二进制文件位于重启后会消失的存储，请先移到持久位置。',
  'autostart.code.AUTOSTART_VOLATILE_DATA': '数据目录位于重启后会消失的存储，请先移到持久位置。',
  'autostart.code.AUTOSTART_VOLATILE_CONFIG': '配置文件位于重启后会消失的存储，请先移到持久位置。',
  'autostart.code.AUTOSTART_BINARY_REPLACED': '运行中的二进制文件已被替换，请先重启 Miao。',
  'autostart.code.AUTOSTART_SELINUX_EXEC': 'SELinux 可能阻止 systemd 执行这个二进制文件，请移到 /usr/local/bin 并运行 restorecon。',
  'autostart.code.AUTOSTART_INVALID_PATH': '请使用不含控制字符的 UTF-8 绝对路径。使用 systemd 时，请将二进制文件移到不含引号或反斜杠的路径。',

  'proxy.title': '代理节点选择',
  'proxy.testDelay': '测试延迟',
  'proxy.testing': '测试中…',
  'proxy.currentNode': '当前节点',
  'proxy.unselected': '未选择',
  'proxy.fromGroup': '来自代理组 {name}',
  'proxy.fromInventory': '来自本地节点清单',
  'proxy.noNodes': '暂无可用节点',
  'proxy.addNode': '添加节点',
  'proxy.empty': '暂无可用代理节点。',
  'proxy.autoSwitch': '节点失效时自动切换',
  'proxy.autoSwitchHelp': '当前节点连续无响应时临时换到可用节点，恢复后自动切回；出口地区可能改变。',
  'proxy.healthDownManual': '「{node}」没有响应（{elapsed}），经代理的网络不可用。请选择其他节点，或开启自动切换。',
  'proxy.healthDownManualOne': '「{node}」没有响应（{elapsed}），经代理的网络不可用。请检查节点或添加其他节点。',
  'proxy.healthDownAuto': '「{node}」没有响应，正在寻找可用节点…',
  'proxy.healthSwitched': '「{node}」没有响应，已临时切换到「{active}」；恢复后自动切回，点选任一节点可固定使用。',
  'proxy.healthAllDown': '所有节点都没有响应。可能是本机网络中断，或节点已失效，请检查网络或刷新订阅。',
  'proxy.elapsedUnderMinute': '不到 1 分钟',
  'proxy.elapsedMinutes': '{minutes} 分钟',

  'nodes.title': '手动节点',
  'nodes.add': '添加',
  'nodes.empty': '暂无手动节点',
  'nodes.edit': '编辑节点',
  'nodes.editNamed': '编辑节点 {tag}',
  'nodes.delete': '删除节点',
  'nodes.deleteNamed': '删除节点 {tag}',

  'subs.title': '订阅管理',
  'subs.schedule': '自动更新订阅',
  'subs.scheduleAria': '自动更新订阅',
  'subs.scheduleInterval': '自动更新间隔',
  'subs.everyHour': '每 1 小时',
  'subs.everyHours': '每 {count} 小时',
  'subs.everyDays': '每 {count} 天',
  'subs.scheduleHelp': '按当前代理模式定时获取最新节点。服务器有变化时代理会重启，连接短暂中断。',
  'subs.scheduleStopped': '代理停止时不更新',
  'subs.scheduleNext': '{when}再次更新',
  'subs.scheduleSaveFailed': '无法保存自动更新设置',
  'subs.result.updated': '已更新节点（{age}）',
  'subs.result.unchanged': '节点无变化（{age}）',
  'subs.result.failed': '更新失败（{age}）',
  'subs.nodeCount': '{count} 个节点',
  'subs.oneNode': '1 个节点',
  'subs.updatedAgo': '{age}更新',
  'subs.justNow': '刚刚',
  'subs.soon': '即将',
  'subs.refresh': '刷新',
  'subs.empty': '暂无订阅',
  'subs.add': '添加订阅',
  'subs.replace': '替换',
  'subs.replacePlaceholder': '粘贴新的订阅链接...',
  'subs.replaceAria': '新的订阅链接',
  'subs.cancelReplace': '取消替换',
  'subs.delete': '删除订阅',
  'subs.replaceLink': '替换链接',
  'subs.replaceLinkAria': '替换订阅链接',
  'subs.localName': '本地订阅',
  'subs.details': '解析详情',
  'subs.detailFastopen': '第 {line} 行：Hysteria2 不使用 TCP fastopen，已自动忽略。',
  'subs.detailWebLinks': '已跳过 {count} 条普通或无法确认用途的 HTTP(S) 网页链接。',
  'subs.statusOkLocal': '成功解析 {count} 个节点 · 本地内容',
  'subs.statusOkRemote': '{count} 个节点 · 已更新',
  'subs.statusCachedLocal': '{count} 个节点 · 使用本地内容',
  'subs.statusCachedRemote': '{count} 个节点 · 使用本地缓存',
  'subs.statusPendingLocal': '等待载入本地内容',
  'subs.statusPendingRemote': '等待首次获取',
  'subs.refreshed': '订阅已刷新',
  'subs.refreshNoChangeSuffix': '，节点没有变化',
  'subs.refreshRetainedSuffix': '，已有节点保留',
  'subs.refreshSeveralFailed': '{total} 个订阅中 {count} 个刷新失败',
  'subs.selectionLost': '；之前选择的节点「{previous}」已不在订阅中，现在使用「{current}」',
  'subs.rowReasonJoiner': '，',
  'subs.sharedFailureSeparator': '：',
  'subs.currentNodeFallback': '当前节点',
  'subs.failureLinkGone': '服务商答复链接不存在（HTTP {status}），请换新的订阅链接',
  'subs.failureLinkGoneNoStatus': '服务商答复链接不存在，请换新的订阅链接',
  'subs.failureAccessDenied': '服务商拒绝访问（HTTP {status}），链接可能已过期',
  'subs.failureAccessDeniedNoStatus': '服务商拒绝访问，链接可能已过期',
  'subs.failureRateLimited': '请求过于频繁（HTTP {status}），请稍后再刷新',
  'subs.failureRateLimitedNoStatus': '请求过于频繁，请稍后再刷新',
  'subs.failureProviderError': '服务商服务器出错（HTTP {status}），请稍后再刷新',
  'subs.failureProviderErrorNoStatus': '服务商服务器出错，请稍后再刷新',
  'subs.failureNoNodes': '服务商的答复里没有可用节点，请检查套餐是否到期或流量用完',
  'subs.failureDns': '找不到订阅服务器的地址，请检查链接，或稍后再刷新',
  'subs.failureDnsNode': '通过节点「{node}」找不到订阅服务器的地址，可换一个节点再刷新',
  'subs.failureCertificate': '订阅服务器的证书无效，已拒绝连接',
  'subs.failureConnect': '连接不到订阅服务器',
  'subs.failureConnectNode': '通过节点「{node}」连接不到订阅服务器，可换一个节点再刷新',
  'subs.failureTimeout': '订阅服务器没有及时答复',
  'subs.failureTimeoutNode': '通过节点「{node}」连接订阅服务器超时，可换一个节点再刷新',
  'subs.failureNodeDead': '当前节点「{node}」没有响应，请切换节点后再刷新；若所有节点都没有响应，请先停止代理再刷新',
  'subs.failureNoNetwork': '当前网络不通，请检查网络连接',
  'subs.failureLocal': '本地订阅内容缺失或不可读',
  'subs.failureUnknown': '上次刷新没有成功',
  'subs.stillUsingNodes': '仍在使用 {count} 个节点',
  'subs.noNodesYet': '还没有节点',
  'toast.subAddedNoNodes': '订阅已保存，但没有取到节点：{reason}',

  'process.title': '进程代理',
  'process.save': '保存',
  'process.blacklist': '黑名单',
  'process.whitelist': '白名单',
  'process.names': '进程/命令名',
  'process.listType': '进程代理名单类型',
  'process.noteWhite': '仅白名单进程使用代理，其他进程直接连接。',
  'process.noteBlack': '黑名单进程直接连接，其他进程使用当前代理节点。',
  'process.needName': '进程代理模式至少需要填写一个进程名',
  'process.nameHasArgs': '进程名不支持命令参数或空格：{name}',
  'process.nameHasPath': '进程名不能包含路径分隔符：{name}',

  'pool.title': '代理池',
  'pool.save': '保存',
  'pool.listen': '监听地址',
  'pool.basePort': '起始端口',
  'pool.username': '用户名',
  'pool.password': '密码',
  'pool.optional': '可选',
  'pool.note': '手动节点使用起始端口段，每个订阅使用后续独立的 1000 端口段。默认监听 0.0.0.0；用户名和密码可留空，填写时需同时填写。',
  'pool.configure': '配置',
  'pool.collapse': '收起',
  'pool.summaryAuth': '已设置认证',
  'pool.summaryNoAuth': '无认证',
  'pool.empty': '保存并启动服务后显示节点端口',
  'pool.copySuccess': '已复制 SOCKS 地址',
  'pool.copyFail': '复制失败，请手动选中地址复制',
  'pool.testNamed': '测试 {tag}',
  'pool.copyNamed': '复制 {tag} 的 SOCKS 地址',
  'pool.portInvalid': '起始端口必须是 1-65535 的整数',
  'pool.listenEmpty': '监听地址不能为空',
  'pool.listenInvalid': '监听地址必须是合法 IP',
  'pool.authPair': '用户名和密码需同时填写或同时留空',
  'pool.unsaved': '未保存',

  'conn.title': '连通性测试',
  'conn.start': '开始测试',
  'conn.stop': '停止测试',
  'conn.timeout': '超时',

  'onboarding.subtitle': '添加订阅或手动节点以开始使用',
  'onboarding.addSub': '添加订阅',
  'onboarding.or': '或',
  'onboarding.addNode': '手动添加节点',

  'modal.cancel': '取消',
  'modal.confirm': '确认',
  'modal.close': '关闭',
  'modal.add': '添加',

  'subModal.title': '添加订阅',
  'subModal.closeAria': '关闭添加订阅弹窗',
  'subModal.source': '订阅来源',
  'subModal.urlMode': '订阅链接',
  'subModal.contentMode': '粘贴内容',
  'subModal.url': '订阅链接',
  'subModal.displayName': '显示名称（可选）',
  'subModal.displayNamePh': '例如：备用订阅',
  'subModal.content': '订阅内容',
  'subModal.contentPh': 'Base64、URI 列表或 Clash YAML',
  'subModal.protocolHint': '自动识别 SS、AnyTLS、SOCKS5、HTTP(S)、Hysteria2、TUIC、VLESS 和 Trojan，支持 Base64 内容。普通网页链接自动跳过。',

  'poolTest.title': '代理节点测试',
  'poolTest.closeAria': '关闭测试结果',
  'poolTest.jsonAria': '响应 JSON',

  'node.editTitle': '编辑节点',
  'node.addTitle': '添加节点',
  'node.closeAria': '关闭节点弹窗',
  'node.protocol': '协议',
  'node.name': '节点名称',
  'node.namePh': '例如：我的节点',
  'node.server': '服务器地址',
  'node.port': '端口',
  'node.cipher': '加密方式',
  'node.usernameOptional': '用户名（可选）',
  'node.passwordOptional': '密码（可选）',
  'node.authOptionalPh': '留空表示无需认证',
  'node.enableTls': '启用 TLS',
  'node.sniOptional': 'SNI（可选）',
  'node.sniPh': '留空使用服务器地址',
  'node.fingerprint': 'TLS 指纹',
  'node.alpnOptional': 'ALPN（可选）',
  'node.skipCert': '跳过证书验证（不推荐）',
  'node.transport': '传输层',
  'node.path': '路径',
  'node.host': 'Host',
  'node.optional': '可选',
  'node.obfsType': '混淆类型',
  'node.obfsPassword': '混淆密码',
  'node.obfsDisabled': '禁用混淆',
  'node.obfsOff': '未启用',
  'node.congestion': '拥塞控制',
  'node.zeroRtt': '启用 0-RTT',
  'node.password': '密码',
  'node.saveNamed': '保存 {label} 节点',
  'node.addNamed': '添加 {label} 节点',
  'node.default': '默认',
  'node.realityNeedFingerprint': 'Reality 节点必须配置 TLS 指纹（uTLS）',

  'connections.title': '连接统计',
  'connections.refresh': '刷新',
  'connections.emptyStopped': '服务未运行，暂无连接统计。',
  'connections.active': '活跃连接',
  'connections.speed': '当前速度',
  'connections.uploadTotal': '累计上传',
  'connections.downloadTotal': '累计下载',
  'connections.total': '总流量',
  'connections.searchPh': '搜索目标、来源、规则、出口、进程',
  'connections.allSources': '全部来源',
  'connections.desc': '降序',
  'connections.asc': '升序',
  'connections.closeAll': '关闭全部连接',
  'connections.networkDist': '协议分布',
  'connections.outboundDist': '出口分布',
  'connections.noData': '暂无数据',
  'connections.target': '目标',
  'connections.ruleOutbound': '规则 / 出口',
  'connections.source': '来源',
  'connections.speedCol': '速度',
  'connections.totalCol': '总量',
  'connections.noMatch': '暂无匹配连接',
  'connections.prev': '上一页',
  'connections.next': '下一页',
  'connections.detail': '连接详情',
  'connections.closeDetail': '关闭详情',
  'connections.closeOne': '关闭连接',
  'connections.id': 'ID',
  'connections.startTime': '开始时间',
  'connections.network': '网络',
  'connections.remote': '远端目标',
  'connections.rule': '规则',
  'connections.chain': '链路',
  'connections.process': '进程',
  'connections.processPath': '进程路径',
  'connections.inbound': '入站',
  'connections.sortDownloadSpeed': '下载速度',
  'connections.sortUploadSpeed': '上传速度',
  'connections.sortDownload': '下载总量',
  'connections.sortUpload': '上传总量',
  'connections.sortStart': '连接时间',
  'connections.sortHost': '目标',
  'connections.sortSource': '来源',
  'connections.sortOutbound': '出口',
  'connections.closeFailed': '关闭连接失败',
  'connections.closeAllFailed': '关闭全部连接失败',
  'connections.mobileUnsupported': '移动端暂不支持连接统计面板',
  'connections.fetchFailed': '连接统计获取失败',
  'connections.fetchFailedStatus': '连接统计获取失败 ({status})',
  'connections.closeFailedStatus': '关闭连接失败 ({status})',
  'connections.closeAllFailedStatus': '关闭全部连接失败 ({status})',

  'toast.serviceStopped': '服务已停止',
  'toast.serviceStarted': '服务已启动',
  'toast.modeSwitched': '已切换为{mode}',
  'toast.fillProcessFirst': '请先填写进程名单并保存',
  'toast.processSaved': '进程代理设置已保存',
  'toast.poolSaved': '代理池设置已保存',
  'toast.switchNode': '已切换到 {name}',
  'toast.switchFailed': '切换节点失败',
  'toast.switchFailedStatus': '切换节点失败 ({status})',
  'toast.proxyRestoringMessage': '{message}，代理正在自动恢复',
  'toast.subAdded': '订阅已添加',
  'toast.subDeleted': '订阅已删除',
  'toast.subReplaced': '订阅链接已替换',
  'toast.sameSubUrl': '新订阅链接不能与原链接相同',
  'toast.nodeUpdated': '节点已更新',
  'toast.nodeAdded': '节点已添加',
  'toast.nodeDeleted': '节点已删除',
  'toast.upgradeNeedRunning': 'sing-box 未运行，暂不检测更新',
  'toast.updateFound': '发现新版本 {version}',
  'toast.upToDate': '当前已是最新版本',
  'toast.upgradeSuccess': '更新成功，等待服务重启…',
  'toast.upgradeTimeout': '服务重启超时，请手动刷新页面',
  'toast.upgradeFailed': '更新失败',
  'toast.requestFailed': '请求失败',
  'toast.poolTestFailed': '节点测试失败',
  'toast.poolTestFailedStatus': '节点测试失败 (HTTP {status})',

  'confirm.upgradeTitle': '更新确认',
  'confirm.upgradeMessage': '确定要从 {current} 更新到 {target} 吗？更新过程中服务会短暂中断。',
  'confirm.upgradeProxy': 'GitHub 代理前缀',
  'confirm.upgradeProxyHint': '直连 GitHub 失败后使用。留空或重置后使用默认值。',
  'confirm.upgradeReset': '重置为默认',
  'confirm.upgradeConfirm': '确认升级',
  'confirm.upgradeProxyInvalid': '代理前缀必须是不带账号、密码和查询参数的 HTTPS 地址',
  'upgrade.cancel': '取消升级',
  'upgrade.cancelFailed': '当前阶段已无法取消升级',
  'upgrade.locked': '程序即将替换，无法取消',
  'confirm.deleteNodeTitle': '删除节点',
  'confirm.deleteNodeMessage': '确定要删除节点 "{tag}" 吗？',
  'confirm.deleteSubTitle': '删除订阅',
  'confirm.deleteSubMessage': '确定要删除“{label}”吗？',

  'delay.timeout': '超时',

  'validation.subEmpty': '订阅链接不能为空',
  'validation.subTooLong': '订阅链接过长',
  'validation.subProtocol': '订阅链接必须使用 HTTP 或 HTTPS 协议',
  'validation.subHost': '订阅链接缺少有效的主机名',
  'validation.subInvalid': '无效的订阅链接格式',
  'validation.tagEmpty': '节点名称不能为空',
  'validation.tagTooLong': '节点名称不能超过 64 个字符',
  'validation.tagCharset': '节点名称只能包含字母、数字、空格、下划线和连字符',
  'validation.serverEmpty': '服务器地址不能为空',
  'validation.serverTooLong': '服务器地址过长',
  'validation.domainDot': '域名必须包含点号',
  'validation.domainPartEmpty': '域名部分不能为空',
  'validation.domainPartTooLong': '域名的每个部分不能超过 63 个字符',
  'validation.domainHyphen': '域名部分不能以连字符开头或结尾',
  'validation.domainCharset': '域名部分只能包含字母、数字和连字符',
  'validation.portInteger': '端口号必须为正整数',
  'validation.portRange': '端口号超出范围',
  'validation.passwordEmpty': '密码不能为空',
  'validation.passwordShort': '密码太短（至少 8 个字符）',
  'validation.passwordLong': '密码过长（最多 256 个字符）',
  'validation.credentialLong': '{label}过长（最多 256 个字符）',
  'validation.uuidEmpty': 'UUID 不能为空',
  'validation.uuidInvalid': 'UUID 格式无效',
  'validation.transportType': '不支持的传输层类型',
  'validation.transportPath': '传输层路径必须以 / 开头',
  'validation.transportHost': 'Host 不能包含空白字符',
  'validation.grpcNameLong': 'gRPC service name 过长',
  'validation.vlessFlow': '不支持的 VLESS flow',
  'validation.obfsNeedType': '请先选择混淆类型',
  'validation.obfsType': '不支持的 Hysteria2 混淆类型',
  'validation.obfsPasswordEmpty': '混淆密码不能为空',
  'validation.obfsPasswordLong': '混淆密码过长（最多 256 个字符）',
  'fields.password': '密码',
  'fields.username': '用户名',
}

const EN = {
  'app.title': 'Miao Panel',
  'app.loading': 'Loading…',
  'app.brand': 'Miao',

  'prefs.themeToLight': 'Switch to light',
  'prefs.themeToDark': 'Switch to dark',
  'prefs.langToEn': 'Switch to English',
  'prefs.langToZh': '切换到中文',
  'prefs.zh': '中',
  'prefs.en': 'EN',
  'prefs.upgrade': 'Upgrade',
  'prefs.upgradePending': 'Update ready',
  'prefs.openCommit': 'Open the current commit',
  'prefs.openLatestCommit': 'Open the pending commit',
  'prefs.changePassword': 'Change password',
  'prefs.signOut': 'Sign out',

  'mode.global': 'Global',
  'mode.process': 'Process',
  'mode.pool': 'Pool',

  'status.running': 'Running',
  'status.stopped': 'Stopped',
  'status.initializing': 'Starting',
  'status.cacheConfig': 'cached config',
  'status.generatedConfig': 'latest config',
  'status.pidUptime': 'PID: {pid} · uptime: {uptime}',
  'status.pidUptimeSource': 'PID: {pid} · uptime: {uptime} · {source}',
  'status.singbox': 'Sing-box {state}',
  'status.preparing': 'Preparing config and starting the service…',
  'status.waitStart': 'Waiting to start',
  'status.viewConnections': 'View connections',
  'status.modeGroup': 'Proxy mode',
  'status.stop': 'Stop',
  'status.start': 'Start',
  'status.cancelStart': 'Cancel start',
  'status.startCancelled': 'Start request cancelled',
  'status.interrupted': 'interrupted',
  'recovery.countdownSeconds': 'Automatic restart in {seconds} s (attempt {attempt}/{max})',
  'recovery.countdownMinutes': 'Automatic restart in {minutes} min (attempt {attempt}/{max})',
  'recovery.startingAttempt': 'Preparing config and starting the service… (attempt {attempt}/{max})',
  'recovery.unexpected': 'The core stopped unexpectedly and the proxy is temporarily interrupted.',
  'recovery.startFailed': 'The core failed to start; the proxy is not running.',
  'recovery.modeDirect': 'Traffic is currently not using the proxy and connects directly.',
  'recovery.modePool': 'Proxy ports are temporarily unavailable.',
  'recovery.signal9': 'The system forcefully terminated the core; a common cause is insufficient memory.',
  'recovery.retryNow': 'Retry now',
  'recovery.reason': 'Reason: {reason}',
  'recovery.gaveUp': 'Automatic restart failed {max} times and will not be retried.',
  'recovery.startAfterFix': 'After fixing the problem, click “Start”.',
  'recovery.recovered': 'The core stopped unexpectedly {exits} times, most recently {time} ago, and recovered automatically.',
  'recovery.unrecorded': 'The old version did not correctly record whether the proxy should run, so it stays off after upgrading; click “Start” when needed.',
  'routing.onStart': 'Network routing is configured automatically when starting',
  'routing.detecting': 'Detecting and configuring network routing…',
  'routing.ready': 'Traffic routing: configured automatically',
  'routing.diagnostics': 'Network diagnostics',
  'routing.nftables': 'Firewall routing',
  'routing.policy_route': 'Policy routing',
  'routing.effective': 'Active: {mode}',
  'routing.dns': 'DNS: {message}',

  'autostart.label': 'Start at boot',
  'autostart.helpOff': 'Open the Miao panel after a reboot and restore the previous running or stopped state of the proxy.',
  'autostart.nextBoot': 'Takes effect at the next boot. Miao keeps running for this session.',
  'autostart.stillRunning': 'Miao will keep running for this session.',
  'autostart.writable': 'Other users can change the binary or a parent directory. Move it to /usr/local/bin and install again.',
  'autostart.otherProgram': 'The service starts a different Miao or uses different settings. Turn it off and back on to use the current settings.',
  'autostart.stepFailed': 'Could not change the start at boot setting. {message}',
  'autostart.code.AUTOSTART_EMBEDDED': 'iVnc manages startup for the embedded panel.',
  'autostart.code.AUTOSTART_UNSUPPORTED_INIT': 'Miao could not find systemd or OpenWrt procd. Configure startup yourself on OpenRC, in containers, or on other systems.',
  'autostart.code.AUTOSTART_INIT_CHECK_FAILED': 'Could not check the service status. Check that the service manager is running and try again.',
  'autostart.code.AUTOSTART_FOREIGN_FILE': 'Another program or user manages {file}. Remove or rename it before enabling start at boot.',
  'autostart.code.AUTOSTART_MODIFIED_FILE': 'Someone edited {file}. Remove or rename it before enabling start at boot.',
  'autostart.code.AUTOSTART_LOADED_ELSEWHERE': 'systemd loaded {file}. Remove or rename it before enabling start at boot.',
  'autostart.code.AUTOSTART_MASKED_ELSEWHERE': 'systemd has masked {file}. Unmask the unit before enabling start at boot.',
  'autostart.code.AUTOSTART_EXTERNAL_START': '{file} already starts this Miao at boot.',
  'autostart.code.AUTOSTART_VOLATILE_BINARY': 'Move the binary to persistent storage so it survives a reboot.',
  'autostart.code.AUTOSTART_VOLATILE_DATA': 'Move the data directory to persistent storage so it survives a reboot.',
  'autostart.code.AUTOSTART_VOLATILE_CONFIG': 'Move the configuration file to persistent storage so it survives a reboot.',
  'autostart.code.AUTOSTART_BINARY_REPLACED': 'The running binary was replaced on disk. Restart Miao first.',
  'autostart.code.AUTOSTART_SELINUX_EXEC': 'SELinux may prevent systemd from executing this binary. Move it to /usr/local/bin and run restorecon.',
  'autostart.code.AUTOSTART_INVALID_PATH': 'Use absolute UTF-8 paths without control characters. For systemd, move the binary to a path without quotes or backslashes.',

  'proxy.title': 'Proxies',
  'proxy.testDelay': 'Test delay',
  'proxy.testing': 'Testing…',
  'proxy.currentNode': 'Current node',
  'proxy.unselected': 'None',
  'proxy.fromGroup': 'From group {name}',
  'proxy.fromInventory': 'From local node list',
  'proxy.noNodes': 'No nodes available',
  'proxy.addNode': 'Add node',
  'proxy.empty': 'No proxy nodes available.',
  'proxy.autoSwitch': 'Switch automatically when the node fails',
  'proxy.autoSwitchHelp': 'When the current node keeps timing out, temporarily use a working node and switch back after it recovers; the exit region may change.',
  'proxy.healthDownManual': '“{node}” is not responding ({elapsed}); proxied networking is unavailable. Choose another node or enable automatic switching.',
  'proxy.healthDownManualOne': '“{node}” is not responding ({elapsed}); proxied networking is unavailable. Check the node or add another node.',
  'proxy.healthDownAuto': '“{node}” is not responding; looking for a working node…',
  'proxy.healthSwitched': '“{node}” is not responding; temporarily switched to “{active}”. It will switch back after recovery; click any node to pin it.',
  'proxy.healthAllDown': 'No node is responding. The host network may be down or the nodes may have failed; check the network or refresh subscriptions.',
  'proxy.elapsedUnderMinute': 'less than 1 minute',
  'proxy.elapsedMinutes': '{minutes} minutes',

  'nodes.title': 'Manual nodes',
  'nodes.add': 'Add',
  'nodes.empty': 'No manual nodes',
  'nodes.edit': 'Edit node',
  'nodes.editNamed': 'Edit node {tag}',
  'nodes.delete': 'Delete node',
  'nodes.deleteNamed': 'Delete node {tag}',

  'subs.title': 'Subscriptions',
  'subs.schedule': 'Auto-update',
  'subs.scheduleAria': 'Auto-update subscriptions',
  'subs.scheduleInterval': 'Automatic update interval',
  'subs.everyHour': 'Every hour',
  'subs.everyHours': 'Every {count} hours',
  'subs.everyDays': 'Every {count} days',
  'subs.scheduleHelp': 'Fetch the latest nodes using the current proxy mode. Server changes restart the proxy and briefly interrupt connections.',
  'subs.scheduleStopped': 'Updates pause while the proxy is stopped',
  'subs.scheduleNext': 'Next update {when}',
  'subs.scheduleSaveFailed': 'Could not save the update schedule',
  'subs.result.updated': 'Nodes updated {age}',
  'subs.result.unchanged': 'Nodes unchanged {age}',
  'subs.result.failed': 'Update failed {age}',
  'subs.nodeCount': '{count} nodes',
  'subs.oneNode': '1 node',
  'subs.updatedAgo': 'updated {age}',
  'subs.justNow': 'just now',
  'subs.soon': 'soon',
  'subs.refresh': 'Refresh',
  'subs.empty': 'No subscriptions',
  'subs.add': 'Add subscription',
  'subs.replace': 'Replace',
  'subs.replacePlaceholder': 'Paste the new subscription URL…',
  'subs.replaceAria': 'New subscription URL',
  'subs.cancelReplace': 'Cancel replace',
  'subs.delete': 'Delete subscription',
  'subs.replaceLink': 'Replace URL',
  'subs.replaceLinkAria': 'Replace subscription URL',
  'subs.localName': 'Local subscription',
  'subs.details': 'Parsing details',
  'subs.detailFastopen': 'Line {line}: TCP fastopen does not apply to Hysteria2 and was ignored.',
  'subs.detailWebLinks': '{count} ordinary or ambiguous HTTP(S) web links were skipped.',
  'subs.statusOkLocal': '{count} nodes parsed · local content',
  'subs.statusOkRemote': '{count} nodes · updated',
  'subs.statusCachedLocal': '{count} nodes · using local content',
  'subs.statusCachedRemote': '{count} nodes · using local cache',
  'subs.statusPendingLocal': 'Waiting to load local content',
  'subs.statusPendingRemote': 'Waiting for first fetch',
  'subs.refreshed': 'Subscriptions refreshed',
  'subs.refreshNoChangeSuffix': '; nodes unchanged',
  'subs.refreshRetainedSuffix': '; existing nodes kept',
  'subs.refreshSeveralFailed': '{count} of {total} subscriptions failed to refresh',
  'subs.selectionLost': '; the selected node "{previous}" is no longer in the subscription; now using "{current}"',
  'subs.rowReasonJoiner': '; ',
  'subs.sharedFailureSeparator': ': ',
  'subs.currentNodeFallback': 'current node',
  'subs.failureLinkGone': 'The provider says the link does not exist (HTTP {status}); replace the subscription link',
  'subs.failureLinkGoneNoStatus': 'The provider says the link does not exist; replace the subscription link',
  'subs.failureAccessDenied': 'The provider denied access (HTTP {status}); the link may have expired',
  'subs.failureAccessDeniedNoStatus': 'The provider denied access; the link may have expired',
  'subs.failureRateLimited': 'Too many requests (HTTP {status}); refresh again later',
  'subs.failureRateLimitedNoStatus': 'Too many requests; refresh again later',
  'subs.failureProviderError': 'The provider server returned an error (HTTP {status}); try again later',
  'subs.failureProviderErrorNoStatus': 'The provider server returned an error; try again later',
  'subs.failureNoNodes': 'The provider answer contains no usable nodes; check whether the plan expired or traffic ran out',
  'subs.failureDns': 'The subscription server address cannot be found; check the link or try again later',
  'subs.failureDnsNode': 'The subscription server address cannot be resolved through node "{node}"; try another node',
  'subs.failureCertificate': 'The subscription server certificate is invalid; the connection was refused',
  'subs.failureConnect': 'Cannot connect to the subscription server',
  'subs.failureConnectNode': 'Cannot connect to the subscription server through node "{node}"; try another node',
  'subs.failureTimeout': 'The subscription server did not answer in time',
  'subs.failureTimeoutNode': 'The connection to the subscription server timed out through node "{node}"; try another node',
  'subs.failureNodeDead': 'The current node "{node}" is not responding. Switch nodes and refresh again. If no nodes respond, stop the proxy before refreshing',
  'subs.failureNoNetwork': 'The network is unavailable; check the network connection',
  'subs.failureLocal': 'The local subscription content is missing or unreadable',
  'subs.failureUnknown': 'The last refresh did not succeed',
  'subs.stillUsingNodes': 'still using {count} nodes',
  'subs.noNodesYet': 'no nodes yet',
  'toast.subAddedNoNodes': 'Subscription saved, but no nodes were fetched: {reason}',

  'process.title': 'Process proxy',
  'process.save': 'Save',
  'process.blacklist': 'Blacklist',
  'process.whitelist': 'Whitelist',
  'process.names': 'Process / command names',
  'process.listType': 'Process list type',
  'process.noteWhite': 'Only whitelisted processes use the proxy. Everything else goes direct.',
  'process.noteBlack': 'Blacklisted processes go direct. Everything else uses the current proxy.',
  'process.needName': 'Process mode needs at least one process name',
  'process.nameHasArgs': 'Process names cannot include arguments or spaces: {name}',
  'process.nameHasPath': 'Process names cannot include path separators: {name}',

  'pool.title': 'Proxy pool',
  'pool.save': 'Save',
  'pool.listen': 'Listen address',
  'pool.basePort': 'Base port',
  'pool.username': 'Username',
  'pool.password': 'Password',
  'pool.optional': 'Optional',
  'pool.note': 'Manual nodes use the base port range. Each subscription gets the next 1000-port block. Default listen is 0.0.0.0. Username and password may be empty, but must be set together.',
  'pool.configure': 'Configure',
  'pool.collapse': 'Hide',
  'pool.summaryAuth': 'Auth on',
  'pool.summaryNoAuth': 'No auth',
  'pool.empty': 'Save and start the service to show node ports',
  'pool.copySuccess': 'SOCKS address copied',
  'pool.copyFail': 'Copy failed. Select the address and copy it manually.',
  'pool.testNamed': 'Test {tag}',
  'pool.copyNamed': 'Copy SOCKS address for {tag}',
  'pool.portInvalid': 'Base port must be an integer from 1 to 65535',
  'pool.listenEmpty': 'Listen address cannot be empty',
  'pool.listenInvalid': 'Listen address must be a valid IP',
  'pool.authPair': 'Username and password must both be set or both be empty',
  'pool.unsaved': 'Unsaved',

  'conn.title': 'Connectivity',
  'conn.start': 'Start tests',
  'conn.stop': 'Stop',
  'conn.timeout': 'Timeout',

  'onboarding.subtitle': 'Add a subscription or a manual node to get started',
  'onboarding.addSub': 'Add subscription',
  'onboarding.or': 'or',
  'onboarding.addNode': 'Add a manual node',

  'modal.cancel': 'Cancel',
  'modal.confirm': 'Confirm',
  'modal.close': 'Close',
  'modal.add': 'Add',

  'subModal.title': 'Add subscription',
  'subModal.closeAria': 'Close add-subscription dialog',
  'subModal.source': 'Subscription source',
  'subModal.urlMode': 'URL',
  'subModal.contentMode': 'Paste content',
  'subModal.url': 'Subscription URL',
  'subModal.displayName': 'Display name (optional)',
  'subModal.displayNamePh': 'e.g. backup',
  'subModal.content': 'Subscription content',
  'subModal.contentPh': 'Base64, URI list, or Clash YAML',
  'subModal.protocolHint': 'Automatically detects SS, AnyTLS, SOCKS5, HTTP(S), Hysteria2, TUIC, VLESS and Trojan, including Base64 content. Ordinary web links are skipped.',

  'poolTest.title': 'Proxy node test',
  'poolTest.closeAria': 'Close test result',
  'poolTest.jsonAria': 'Response JSON',

  'node.editTitle': 'Edit node',
  'node.addTitle': 'Add node',
  'node.closeAria': 'Close node dialog',
  'node.protocol': 'Protocol',
  'node.name': 'Node name',
  'node.namePh': 'e.g. my node',
  'node.server': 'Server',
  'node.port': 'Port',
  'node.cipher': 'Cipher',
  'node.usernameOptional': 'Username (optional)',
  'node.passwordOptional': 'Password (optional)',
  'node.authOptionalPh': 'Leave empty for no auth',
  'node.enableTls': 'Enable TLS',
  'node.sniOptional': 'SNI (optional)',
  'node.sniPh': 'Leave empty to use the server address',
  'node.fingerprint': 'TLS fingerprint',
  'node.alpnOptional': 'ALPN (optional)',
  'node.skipCert': 'Skip certificate verification (not recommended)',
  'node.transport': 'Transport',
  'node.path': 'Path',
  'node.host': 'Host',
  'node.optional': 'Optional',
  'node.obfsType': 'Obfuscation type',
  'node.obfsPassword': 'Obfuscation password',
  'node.obfsDisabled': 'Disabled',
  'node.obfsOff': 'Off',
  'node.congestion': 'Congestion control',
  'node.zeroRtt': 'Enable 0-RTT',
  'node.password': 'Password',
  'node.saveNamed': 'Save {label} node',
  'node.addNamed': 'Add {label} node',
  'node.default': 'Default',
  'node.realityNeedFingerprint': 'Reality nodes require a TLS fingerprint (uTLS)',

  'connections.title': 'Connections',
  'connections.refresh': 'Refresh',
  'connections.emptyStopped': 'Service is not running. No connection stats yet.',
  'connections.active': 'Active',
  'connections.speed': 'Current speed',
  'connections.uploadTotal': 'Upload total',
  'connections.downloadTotal': 'Download total',
  'connections.total': 'Total traffic',
  'connections.searchPh': 'Search host, source, rule, outbound, process',
  'connections.allSources': 'All sources',
  'connections.desc': 'Desc',
  'connections.asc': 'Asc',
  'connections.closeAll': 'Close all connections',
  'connections.networkDist': 'Protocols',
  'connections.outboundDist': 'Outbounds',
  'connections.noData': 'No data',
  'connections.target': 'Target',
  'connections.ruleOutbound': 'Rule / outbound',
  'connections.source': 'Source',
  'connections.speedCol': 'Speed',
  'connections.totalCol': 'Total',
  'connections.noMatch': 'No matching connections',
  'connections.prev': 'Previous',
  'connections.next': 'Next',
  'connections.detail': 'Connection details',
  'connections.closeDetail': 'Close details',
  'connections.closeOne': 'Close connection',
  'connections.id': 'ID',
  'connections.startTime': 'Started',
  'connections.network': 'Network',
  'connections.remote': 'Remote target',
  'connections.rule': 'Rule',
  'connections.chain': 'Chain',
  'connections.process': 'Process',
  'connections.processPath': 'Process path',
  'connections.inbound': 'Inbound',
  'connections.sortDownloadSpeed': 'Download speed',
  'connections.sortUploadSpeed': 'Upload speed',
  'connections.sortDownload': 'Download total',
  'connections.sortUpload': 'Upload total',
  'connections.sortStart': 'Start time',
  'connections.sortHost': 'Target',
  'connections.sortSource': 'Source',
  'connections.sortOutbound': 'Outbound',
  'connections.closeFailed': 'Failed to close connection',
  'connections.closeAllFailed': 'Failed to close all connections',
  'connections.mobileUnsupported': 'The connections panel is not available on mobile',
  'connections.fetchFailed': 'Failed to load connections',
  'connections.fetchFailedStatus': 'Failed to load connections ({status})',
  'connections.closeFailedStatus': 'Failed to close connection ({status})',
  'connections.closeAllFailedStatus': 'Failed to close all connections ({status})',

  'toast.serviceStopped': 'Service stopped',
  'toast.serviceStarted': 'Service started',
  'toast.modeSwitched': 'Switched to {mode}',
  'toast.fillProcessFirst': 'Add a process list and save it first',
  'toast.processSaved': 'Process proxy settings saved',
  'toast.poolSaved': 'Proxy pool settings saved',
  'toast.switchNode': 'Switched to {name}',
  'toast.switchFailed': 'Failed to switch node',
  'toast.switchFailedStatus': 'Failed to switch node ({status})',
  'toast.proxyRestoringMessage': '{message}; the proxy is being restored automatically',
  'toast.subAdded': 'Subscription added',
  'toast.subDeleted': 'Subscription deleted',
  'toast.subReplaced': 'Subscription URL replaced',
  'toast.sameSubUrl': 'The new URL must be different from the current one',
  'toast.nodeUpdated': 'Node updated',
  'toast.nodeAdded': 'Node added',
  'toast.nodeDeleted': 'Node deleted',
  'toast.upgradeNeedRunning': 'sing-box is not running, so updates are not checked',
  'toast.updateFound': 'Update available: {version}',
  'toast.upToDate': 'Already up to date',
  'toast.upgradeSuccess': 'Update installed. Waiting for restart…',
  'toast.upgradeTimeout': 'Restart timed out. Refresh the page manually.',
  'toast.upgradeFailed': 'Update failed',
  'toast.requestFailed': 'Request failed',
  'toast.poolTestFailed': 'Node test failed',
  'toast.poolTestFailedStatus': 'Node test failed (HTTP {status})',

  'confirm.upgradeTitle': 'Confirm update',
  'confirm.upgradeMessage': 'Update from {current} to {target}? The service will pause briefly.',
  'confirm.upgradeProxy': 'GitHub proxy prefix',
  'confirm.upgradeProxyHint': 'Used when GitHub cannot be reached directly. Empty or reset uses the default.',
  'confirm.upgradeReset': 'Reset to default',
  'confirm.upgradeConfirm': 'Start upgrade',
  'confirm.upgradeProxyInvalid': 'The proxy prefix must be HTTPS without credentials or a query',
  'upgrade.cancel': 'Cancel upgrade',
  'upgrade.cancelFailed': 'This upgrade can no longer be cancelled',
  'upgrade.locked': 'The program is about to be replaced and can no longer be cancelled',
  'confirm.deleteNodeTitle': 'Delete node',
  'confirm.deleteNodeMessage': 'Delete node "{tag}"?',
  'confirm.deleteSubTitle': 'Delete subscription',
  'confirm.deleteSubMessage': 'Delete “{label}”?',

  'delay.timeout': 'timeout',

  'validation.subEmpty': 'Subscription URL cannot be empty',
  'validation.subTooLong': 'Subscription URL is too long',
  'validation.subProtocol': 'Subscription URL must use HTTP or HTTPS',
  'validation.subHost': 'Subscription URL is missing a hostname',
  'validation.subInvalid': 'Invalid subscription URL',
  'validation.tagEmpty': 'Node name cannot be empty',
  'validation.tagTooLong': 'Node name cannot exceed 64 characters',
  'validation.tagCharset': 'Node name can only contain letters, numbers, spaces, underscores, and hyphens',
  'validation.serverEmpty': 'Server address cannot be empty',
  'validation.serverTooLong': 'Server address is too long',
  'validation.domainDot': 'Domain must contain a dot',
  'validation.domainPartEmpty': 'Domain labels cannot be empty',
  'validation.domainPartTooLong': 'Each domain label cannot exceed 63 characters',
  'validation.domainHyphen': 'Domain labels cannot start or end with a hyphen',
  'validation.domainCharset': 'Domain labels can only contain letters, numbers, and hyphens',
  'validation.portInteger': 'Port must be a positive integer',
  'validation.portRange': 'Port is out of range',
  'validation.passwordEmpty': 'Password cannot be empty',
  'validation.passwordShort': 'Password is too short (at least 8 characters)',
  'validation.passwordLong': 'Password is too long (256 characters max)',
  'validation.credentialLong': '{label} is too long (256 characters max)',
  'validation.uuidEmpty': 'UUID cannot be empty',
  'validation.uuidInvalid': 'Invalid UUID',
  'validation.transportType': 'Unsupported transport type',
  'validation.transportPath': 'Transport path must start with /',
  'validation.transportHost': 'Host cannot contain whitespace',
  'validation.grpcNameLong': 'gRPC service name is too long',
  'validation.vlessFlow': 'Unsupported VLESS flow',
  'validation.obfsNeedType': 'Choose an obfuscation type first',
  'validation.obfsType': 'Unsupported Hysteria2 obfuscation type',
  'validation.obfsPasswordEmpty': 'Obfuscation password cannot be empty',
  'validation.obfsPasswordLong': 'Obfuscation password is too long (256 characters max)',
  'fields.password': 'Password',
  'fields.username': 'Username',
}

const DICTS = { zh: ZH, en: EN }

function readStored(key, allowed) {
  try {
    const value = window.localStorage.getItem(key)
    if (allowed.includes(value)) return value
  } catch {
    // ignore
  }
  return null
}

function detectLocale() {
  const language = typeof navigator === 'undefined' ? '' : navigator.language || ''
  return language.toLowerCase().startsWith('zh') ? 'zh' : 'en'
}

export function interpolate(template, vars) {
  if (!vars) return template
  return template.replace(/\{(\w+)\}/g, (_, name) => (
    vars[name] == null ? '' : String(vars[name])
  ))
}

export function translate(locale, key, vars) {
  const table = DICTS[locale] || ZH
  const template = table[key] ?? ZH[key] ?? key
  return interpolate(template, vars)
}

const THEME_REVEAL_MS = 560
const THEME_REVEAL_SELECTOR = '.theme-reveal-veil'

export function applyDocumentPrefs(theme, locale) {
  const root = document.documentElement
  root.setAttribute('data-theme', theme)
  root.lang = locale === 'zh' ? 'zh-CN' : 'en'
  document.title = translate(locale, 'app.title')
}

function persistPreference(key, value) {
  try {
    window.localStorage.setItem(key, value)
  } catch {
    // ignore
  }
}

function prefersReducedMotion() {
  return typeof window !== 'undefined'
    && typeof window.matchMedia === 'function'
    && window.matchMedia('(prefers-reduced-motion: reduce)').matches
}

function themeRevealRadius(x, y) {
  const width = window.innerWidth || 0
  const height = window.innerHeight || 0
  return Math.hypot(Math.max(x, width - x), Math.max(y, height - y))
}

function clearThemeReveal() {
  document.querySelectorAll(THEME_REVEAL_SELECTOR).forEach((node) => node.remove())
}

function revealOrigin(event) {
  const origin = event?.currentTarget
  const rect = origin && typeof origin.getBoundingClientRect === 'function'
    ? origin.getBoundingClientRect()
    : null
  const x = rect ? rect.left + rect.width / 2 : (window.innerWidth || 0) / 2
  const y = rect ? rect.top + rect.height / 2 : 0
  return { x, y, radius: Math.max(themeRevealRadius(x, y), 1) }
}

export function revealThemeChange(nextTheme, event, previousTheme) {
  const root = document.documentElement
  const fromTheme = previousTheme || root.getAttribute('data-theme') || 'light'
  clearThemeReveal()

  if (prefersReducedMotion() || fromTheme === nextTheme) {
    root.setAttribute('data-theme', nextTheme)
    return null
  }

  const { x, y, radius } = revealOrigin(event)
  const veil = document.createElement('div')
  veil.className = 'theme-reveal-veil'
  veil.setAttribute('data-theme', fromTheme)
  veil.style.setProperty('--theme-reveal-x', `${x}px`)
  veil.style.setProperty('--theme-reveal-y', `${y}px`)
  veil.style.setProperty('--theme-reveal-radius', `${radius}px`)
  document.body.appendChild(veil)

  root.setAttribute('data-theme', nextTheme)

  const cleanup = () => {
    veil.removeEventListener('animationend', cleanup)
    veil.remove()
  }

  requestAnimationFrame(() => {
    requestAnimationFrame(() => {
      veil.classList.add('is-revealing')
    })
  })
  veil.addEventListener('animationend', cleanup)
  window.setTimeout(cleanup, THEME_REVEAL_MS + 80)
  return veil
}

const PrefsContext = createContext(null)

export function PrefsProvider({ children }) {
  const [theme, setThemeState] = useState(() => readStored(THEME_STORAGE_KEY, ['dark', 'light']) || 'light')
  const [locale, setLocaleState] = useState(() => readStored(LOCALE_STORAGE_KEY, ['zh', 'en']) || detectLocale())

  useEffect(() => {
    applyDocumentPrefs(theme, locale)
  }, [theme, locale])

  const setTheme = useCallback((next, event) => {
    const value = next === 'dark' ? 'dark' : 'light'
    setThemeState((current) => {
      if (current !== value) revealThemeChange(value, event, current)
      return value
    })
    persistPreference(THEME_STORAGE_KEY, value)
  }, [])

  const setLocale = useCallback((next) => {
    const value = next === 'en' ? 'en' : 'zh'
    setLocaleState(value)
    persistPreference(LOCALE_STORAGE_KEY, value)
  }, [])

  const t = useCallback((key, vars) => translate(locale, key, vars), [locale])

  const value = useMemo(() => ({
    theme,
    locale,
    setTheme,
    setLocale,
    t,
  }), [theme, locale, setTheme, setLocale, t])

  return <PrefsContext.Provider value={value}>{children}</PrefsContext.Provider>
}

export function useI18n() {
  const ctx = useContext(PrefsContext)
  if (ctx) return ctx
  return {
    theme: 'light',
    locale: 'zh',
    setTheme: () => {},
    setLocale: () => {},
    t: (key, vars) => translate('zh', key, vars),
  }
}
