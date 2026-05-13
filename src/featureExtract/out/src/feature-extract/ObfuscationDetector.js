/**
 * 可疑混淆代码检测器
 *
 * 只检测恶意代码中常见的混淆模式：
 * 1. 字符串数组混淆（字符数组拼接）
 * 2. Packer 混淆（eval(function(p,a,c,k,e,d){...})）
 */
import traverse from '@babel/traverse';
import * as t from '@babel/types';
/**
 * 检测 AST 中的可疑混淆代码
 *
 * 只检测两种恶意代码中常见的混淆模式：
 * 1. 字符串数组混淆（字符数组拼接）：var _xxx = '...' + _xxx[0]
 * 2. Packer 混淆：eval(function(p,a,c,k,e,d){...})
 *
 * @param ast AST 节点
 * @returns 可疑混淆特征
 */
export function detectSuspiciousObfuscation(ast) {
    const features = {
        isSuspiciousObfuscated: false,
        obfuscationTypes: [],
        metrics: {
            stringArrayObfuscation: false,
            packerPattern: false,
            evalCallCount: 0
        }
    };
    // 用于跟踪字符串数组变量
    const stringArrayVars = new Set();
    // 遍历 AST，检测可疑混淆模式
    traverse(ast, {
        // 检测字符串数组混淆模式: var _xxx = '...'
        VariableDeclarator(path) {
            if (t.isIdentifier(path.node.id) &&
                t.isStringLiteral(path.node.init)) {
                const varName = path.node.id.name;
                const stringValue = path.node.init.value;
                // 检查是否是长字符串（可能是字符串数组）
                // 模式：变量名以 _ 开头，且字符串长度 > 20
                if (stringValue.length > 20 && /^_[a-zA-Z0-9]+$/.test(varName)) {
                    stringArrayVars.add(varName);
                }
            }
        },
        // 检测字符串数组访问: _xxx[0]
        MemberExpression(path) {
            if (t.isIdentifier(path.node.object) &&
                t.isNumericLiteral(path.node.property)) {
                const varName = path.node.object.name;
                // 如果访问的是之前检测到的字符串数组变量，则判定为字符串数组混淆
                if (stringArrayVars.has(varName)) {
                    features.metrics.stringArrayObfuscation = true;
                    if (!features.obfuscationTypes.includes('string_array')) {
                        features.obfuscationTypes.push('string_array');
                    }
                }
            }
        },
        // 检测 Packer 混淆：eval(function(p,a,c,k,e,d){...}) 或 eval((function(p,a,c,k,e,d){...})(...))
        CallExpression(path) {
            // 检测 eval() 调用
            if (t.isIdentifier(path.node.callee)) {
                const funcName = path.node.callee.name.toLowerCase();
                if (funcName === 'eval') {
                    features.metrics.evalCallCount++;
                    // 检查是否是 Packer 模式
                    // 模式1: eval(function(p,a,c,k,e,d){...})
                    // 模式2: eval((function(p,a,c,k,e,d){...})('...'))  ← IIFE，Packer 常用写法
                    if (path.node.arguments.length > 0) {
                        const firstArg = path.node.arguments[0];
                        let funcNode = null;
                        if (t.isFunctionExpression(firstArg) || t.isArrowFunctionExpression(firstArg)) {
                            funcNode = firstArg;
                        }
                        else if (t.isCallExpression(firstArg) &&
                            (t.isFunctionExpression(firstArg.callee) || t.isArrowFunctionExpression(firstArg.callee))) {
                            // IIFE: (function(p,a,c,k,e,d){...})(...) 作为 eval 的第一个参数
                            funcNode = firstArg.callee;
                        }
                        if (funcNode) {
                            const params = funcNode.params;
                            // 检测 Packer 参数模式：p,a,c,k,e,d 或类似（4-6个参数）
                            if (params.length >= 4 && params.length <= 6) {
                                const paramNames = params
                                    .map(p => t.isIdentifier(p) ? p.name : '')
                                    .filter(name => name.length > 0)
                                    .join(',');
                                // Packer 典型参数：p,a,c,k,e,d 或 p,a,c,k,e
                                // 检查是否包含 Packer 的典型参数名
                                const packerParamPattern = /^[p,a,c,k,e,d]+$/;
                                const paramChars = paramNames.replace(/,/g, '');
                                if (packerParamPattern.test(paramChars) ||
                                    (paramNames.includes('p') && paramNames.includes('a') && paramNames.includes('c'))) {
                                    features.metrics.packerPattern = true;
                                    if (!features.obfuscationTypes.includes('packer')) {
                                        features.obfuscationTypes.push('packer');
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    });
    // 综合判断：满足任一规则即判定为可疑混淆
    features.isSuspiciousObfuscated =
        features.metrics.stringArrayObfuscation ||
            features.metrics.packerPattern;
    return features;
}
//# sourceMappingURL=ObfuscationDetector.js.map