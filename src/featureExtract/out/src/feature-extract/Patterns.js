import topDomains from './top-domains.json';
import domainList from './domain_list.json';
export const IP_Pattern = /(?:^|\s)(?!0\.0\.0\.0|127\.0\.0\.1|10(\.\d{1,3}){3}|172\.(1[6-9]|2[0-9]|3[0-1])(\.\d{1,3}){2}|192\.168(\.\d{1,3}){2})(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})(?:\s|$)/g;
export const base64_Pattern = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;
// eslint-disable-next-line no-useless-escape
export const byteString_Pattern = /\".*(\\x[0-9a-f]{2})+.*\"/i;
const schema_pattern_string = '(?:http|https|ftp|sftp|ssh|smtp|imap|pop3|ldap|dns|telnet|nfs|rdp|webdav|irc):\\/\\/';
let domain_pattern;
export function getDomainPattern() {
    if (domain_pattern) {
        return domain_pattern;
    }
    let domain_pattern_string = '(?:[a-zA-Z0-9\\-]+\\.)+';
    const domainArr = topDomains['most-used-tlds'];
    for (let i = 0; i < domainArr.length; i++) {
        const domain = domainArr[i].substring(1);
        if (i === 0) {
            domain_pattern_string += '(?:' + domain + '|';
        }
        else if (i < domainArr.length - 1) {
            domain_pattern_string += domain + '|';
        }
        else {
            domain_pattern_string += domain + ')';
        }
    }
    domain_pattern = new RegExp(domain_pattern_string);
    return domain_pattern;
}
export const Network_Command_Pattern = /(curl)|(wget)|(host)|(ping)|(\/dev\/tcp)/;
export const SensitiveStringPattern = /(\/etc\/shadow)|(\.bashrc)|(.zshrc)|(\/etc\/hosts)|(\/etc\/passwd)|(\/bin\/sh)|(\/etc\/group)|(\/etc\/ld\.so\.preload)|(\/etc\/sysctl\.conf)|(\/etc\/shell)|(\/etc\/crontab)|(Software\\Microsoft)|(SOFTWARE\\Microsoft)|(AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup)|(RunServicesOnce)|(malpip)|(notmalfunc)|(\\\{executable\\\})|(\\145\\166\\141\\154)|(pty\.spawn\('\/bin\/bash'\))|(bash -i)|(-ExecutionPolicy Bypass)|(luxtrust)|(daasadmin)|(DESKTOP-4E1IS0K)|(discordapp\.com\/attachments)|(filetransfer\.)/;
export function getDomainType(domain) {
    // 处理可能包含协议的域名（如 http://example.com）
    let cleanDomain = domain;
    const protocolIndex = domain.indexOf('://');
    if (protocolIndex !== -1) {
        cleanDomain = domain.substring(protocolIndex + 3);
    }
    // 移除路径部分（如 example.com/path -> example.com）
    const pathIndex = cleanDomain.indexOf('/');
    if (pathIndex !== -1) {
        cleanDomain = cleanDomain.substring(0, pathIndex);
    }
    // 移除端口部分（如 example.com:8080 -> example.com）
    const portIndex = cleanDomain.indexOf(':');
    if (portIndex !== -1) {
        cleanDomain = cleanDomain.substring(0, portIndex);
    }
    // 移除查询参数部分（如 example.com?param=value -> example.com）
    const queryIndex = cleanDomain.indexOf('?');
    if (queryIndex !== -1) {
        cleanDomain = cleanDomain.substring(0, queryIndex);
    }
    // 检查域名类型
    // 先检查精确匹配
    if (domainList.white_domain_list.includes(cleanDomain)) {
        return 1;
    }
    else if (domainList.black_domain_list.includes(cleanDomain)) {
        return 4;
    }
    else if (domainList.common_domain_list.includes(cleanDomain)) {
        return 2;
    }
    // 检查子域名匹配（例如：subdomain.oast.fun 应该匹配 oast.fun）
    // 对于黑名单域名，检查是否以该域名结尾（包括子域名）
    for (const blackDomain of domainList.black_domain_list) {
        if (cleanDomain === blackDomain || cleanDomain.endsWith('.' + blackDomain)) {
            return 4;
        }
    }
    // 对于白名单域名，也检查子域名匹配
    for (const whiteDomain of domainList.white_domain_list) {
        if (cleanDomain === whiteDomain || cleanDomain.endsWith('.' + whiteDomain)) {
            return 1;
        }
    }
    // 对于常见域名，也检查子域名匹配
    for (const commonDomain of domainList.common_domain_list) {
        if (cleanDomain === commonDomain || cleanDomain.endsWith('.' + commonDomain)) {
            return 2;
        }
    }
    return 3;
}
export function getDomainsType(domains) {
    const result = [];
    for (const domain of domains) {
        result.push(getDomainType(domain));
    }
    // 返回最大值（最危险的域名类型）
    // 1: 白名单（最安全）
    // 2: 常见域名
    // 3: 未知域名
    // 4: 黑名单（最危险）
    return Math.max(...result);
}
//# sourceMappingURL=Patterns.js.map