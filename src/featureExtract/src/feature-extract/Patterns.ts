import topDomains from './top-domains.json'
import domainList from './domain_list.json'

export const IP_Pattern = /(?:^|\s)(?!0\.0\.0\.0|127\.0\.0\.1|10(\.\d{1,3}){3}|172\.(1[6-9]|2[0-9]|3[0-1])(\.\d{1,3}){2}|192\.168(\.\d{1,3}){2})(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})(?:\s|$)/g

export const base64_Pattern = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/

// eslint-disable-next-line no-useless-escape
export const byteString_Pattern = /\".*(\\x[0-9a-f]{2})+.*\"/i

const schema_pattern_string = '(?:http|https|ftp|sftp|ssh|smtp|imap|pop3|ldap|dns|telnet|nfs|rdp|webdav|irc):\\/\\/'

let domain_pattern: RegExp

export function getDomainPattern () {
  if (domain_pattern) {
    return domain_pattern
  }
  let domain_pattern_string = '(?:[a-zA-Z0-9\\-]+\\.)+'
  const domainArr = topDomains['most-used-tlds']
  for (let i = 0; i < domainArr.length; i++) {
    const domain = domainArr[i].substring(1)
    if (i === 0) {
      domain_pattern_string += '(?:' + domain + '|'
    } else if (i < domainArr.length - 1) {
      domain_pattern_string += domain + '|'
    } else {
      domain_pattern_string += domain + ')'
    }
  }
  domain_pattern = new RegExp(domain_pattern_string)
  return domain_pattern
}

export const Network_Command_Pattern = /(curl)|(wget)|(host)|(ping)|(\/dev\/tcp)/

/**
 * 字符串字面量扫描：恶意 npm/脚本中较常见、且尽量「具体」的子串。
 * 避免加入单独高频词（如 webhook、discord），以免良性依赖大量误报。
 */
const _SENSITIVE_STRING_ALTERNATIVES = [
  // Unix 敏感路径与配置
  '(\\/etc\\/shadow)',
  '(\\.bashrc)',
  '(\\.zshrc)',
  '(\\/etc\\/hosts)',
  '(\\/etc\\/passwd)',
  '(\\/bin\\/sh)',
  '(\\/etc\\/group)',
  '(\\/etc\\/ld\\.so\\.preload)',
  '(\\/etc\\/sysctl\\.conf)',
  '(\\/etc\\/shell)',
  '(\\/etc\\/crontab)',
  '(\\/proc\\/self\\/environ)',
  // Windows 路径 / 持久化（每个路径段在源码中为单反斜杠）
  '(Software\\Microsoft)',
  '(SOFTWARE\\Microsoft)',
  '(AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup)',
  '(RunServicesOnce)',
  '(CurrentVersion\\Run)',
  // 研究样本 / 已知恶意标记
  '(malpip)',
  '(notmalfunc)',
  '(\\\\\\{executable\\\\\\})',
  '(\\145\\166\\141\\154)',
  // 反交互 shell / 绕过执行策略
  '(pty\\.spawn\\(\'/bin/bash\'\\))',
  '(bash\\s+-i)',
  '(-ExecutionPolicy Bypass)',
  '(luxtrust)',
  '(daasadmin)',
  // 挖矿池与常见矿工标识（_supply chain 恶意依赖）
  '(stratum\\+tcp:)',
  '(stratum\\+ssl:)',
  '(\\bxmrig\\b)',
  '(\\bcryptonight\\b)',
  '(\\bcoinhive\\b)',
  // PowerShell 下载与反射执行（字面量常见）
  '(Invoke-Expression)',
  '(IEX\\s*\\()',
  '(powershell(\\.exe)?\\s+-\\s*[eE][a-z]{0,15}\\b)',
  '(DownloadString\\s*\\()',
  // Windows LOLBins / 脚本宿主
  '(certutil(\\.exe)?\\s+-urlcache)',
  '(mshta\\s+(https?:|javascript:))',
  '(bitsadmin\\s+/transfer)',
  '(regsvr32(\\.exe)?[^\\n;]{0,96}https?:\\/\\/)',
  '(ActiveXObject\\s*\\(\\s*[\'"]WScript\\.Shell)',
  // Telegram Bot API（窃取/远控投递常见）
  '(api\\.telegram\\.org/bot)',
  // Discord：附件、转账域名、Webhook（含 API 版本路径）
  '(discordapp\\.com\\/attachments)',
  '(filetransfer\\.)',
  '(discord\\.com\\/api\\/webhooks\\/\\d+\\/)',
  '(discord\\.com\\/api\\/v\\d+\\/webhooks\\/\\d+\\/)',
  '(discord.*token|token.*discord)',
  '(AppData.*Discord)',
  // 公网文本托管（载荷投递）
  '(pastebin\\.com\\/raw\\/)',
  // 管道解 base64 后执行（常见 one-liner）
  '(base64\\s+-d\\s*\\|)',
  '(base64\\s+--decode\\s*\\|)'
].join('|')

// eslint-disable-next-line prefer-regex-literals -- 由片段拼接，便于维护与审阅
export const SensitiveStringPattern = new RegExp(_SENSITIVE_STRING_ALTERNATIVES, 'i')

export function getDomainType(domain: string) {
  // 处理可能包含协议的域名（如 http://example.com）
  let cleanDomain = domain
  const protocolIndex = domain.indexOf('://')
  if (protocolIndex !== -1) {
    cleanDomain = domain.substring(protocolIndex + 3)
  }
  
  // 移除路径部分（如 example.com/path -> example.com）
  const pathIndex = cleanDomain.indexOf('/')
  if (pathIndex !== -1) {
    cleanDomain = cleanDomain.substring(0, pathIndex)
  }
  
  // 移除端口部分（如 example.com:8080 -> example.com）
  const portIndex = cleanDomain.indexOf(':')
  if (portIndex !== -1) {
    cleanDomain = cleanDomain.substring(0, portIndex)
  }
  
  // 移除查询参数部分（如 example.com?param=value -> example.com）
  const queryIndex = cleanDomain.indexOf('?')
  if (queryIndex !== -1) {
    cleanDomain = cleanDomain.substring(0, queryIndex)
  }
  
  // 检查域名类型
  // 先检查精确匹配
  if (domainList.white_domain_list.includes(cleanDomain)) {
    return 1
  } else if (domainList.black_domain_list.includes(cleanDomain)) {
    return 4
  } else if (domainList.common_domain_list.includes(cleanDomain)) {
    return 2
  }
  
  // 检查子域名匹配（例如：subdomain.oast.fun 应该匹配 oast.fun）
  // 对于黑名单域名，检查是否以该域名结尾（包括子域名）
  for (const blackDomain of domainList.black_domain_list) {
    if (cleanDomain === blackDomain || cleanDomain.endsWith('.' + blackDomain)) {
      return 4
    }
  }
  
  // 对于白名单域名，也检查子域名匹配
  for (const whiteDomain of domainList.white_domain_list) {
    if (cleanDomain === whiteDomain || cleanDomain.endsWith('.' + whiteDomain)) {
      return 1
    }
  }
  
  // 对于常见域名，也检查子域名匹配
  for (const commonDomain of domainList.common_domain_list) {
    if (cleanDomain === commonDomain || cleanDomain.endsWith('.' + commonDomain)) {
      return 2
    }
  }
  
  return 3
}

export function getDomainsType(domains: string[]) {
  const result: number[] = []
  for (const domain of domains) {
    result.push(getDomainType(domain))
  }
  // 返回最大值（最危险的域名类型）
  // 1: 白名单（最安全）
  // 2: 常见域名
  // 3: 未知域名
  // 4: 黑名单（最危险）
  return Math.max(...result)
}