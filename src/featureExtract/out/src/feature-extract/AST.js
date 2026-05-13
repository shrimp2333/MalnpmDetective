var __awaiter = (this && this.__awaiter) || function (thisArg, _arguments, P, generator) {
    function adopt(value) { return value instanceof P ? value : new P(function (resolve) { resolve(value); }); }
    return new (P || (P = Promise))(function (resolve, reject) {
        function fulfilled(value) { try { step(generator.next(value)); } catch (e) { reject(e); } }
        function rejected(value) { try { step(generator["throw"](value)); } catch (e) { reject(e); } }
        function step(result) { result.done ? resolve(result.value) : adopt(result.value).then(fulfilled, rejected); }
        step((generator = generator.apply(thisArg, _arguments || [])).next());
    });
};
import { parse } from '@babel/core';
import traverse from '@babel/traverse';
import { isMemberExpression } from '@babel/types';
import * as t from '@babel/types';
import { base64_Pattern, getDomainPattern, IP_Pattern, SensitiveStringPattern, getDomainsType } from './Patterns';
import { getFileLogger } from '../FileLogger';
import { detectSuspiciousObfuscation } from './ObfuscationDetector';
const MAX_STRING_LENGTH = 66875;
/**
 * Analyze the JavaScript code by AST and extract the feature information.
 * @param code JavaScript code
 * @param featureSet feature information
 * @param isInstallScript whether the JavaScript file name is present in install script
 * @param targetJSFilePath current analyzed file path
 * @param positionRecorder feature position recorder
 * @returns feature information
 */
export function extractFeaturesFromJSFileByAST(code, featureSet, isInstallScript, targetJSFilePath, positionRecorder) {
    return __awaiter(this, void 0, void 0, function* () {
        function getRecord(path) {
            return {
                filePath: targetJSFilePath,
                content: path.node.loc
            };
        }
        const logger = yield getFileLogger();
        let ast;
        try {
            // 解析 AST，Babel 默认会保留注释，但标识符节点不包含注释信息
            // 因此注释不会影响标识符名称的匹配
            ast = parse(code, {
                sourceType: 'unambiguous'
            });
            // 检测可疑混淆代码（在遍历之前先检测）
            // 只检测两种恶意代码中常见的混淆模式：
            // 1. 字符串数组混淆（字符数组拼接）
            // 2. Packer 混淆（eval(function(p,a,c,k,e,d){...})）
            const obfuscationFeatures = detectSuspiciousObfuscation(ast);
            // 基于 isSuspiciousObfuscated 标志设置可疑混淆标志
            if (obfuscationFeatures.isSuspiciousObfuscated) {
                featureSet.includeSuspiciousObfuscate = true;
                // 记录可疑混淆检测结果（包含类型信息）
                positionRecorder.addRecord('includeSuspiciousObfuscate', {
                    filePath: targetJSFilePath,
                    content: JSON.stringify({
                        types: obfuscationFeatures.obfuscationTypes,
                        metrics: obfuscationFeatures.metrics,
                        isInstallScript: isInstallScript
                    })
                });
            }
        }
        catch (error) {
            yield logger.log('Current analyzed file is ' + targetJSFilePath);
            const errorObj = error;
            yield logger.log(`ERROR MESSAGE: ${errorObj.name}: ${errorObj.message}`);
            yield logger.log('ERROR STACK:' + errorObj.stack);
        }
        try {
            traverse(ast, {
                CallExpression: function (path) {
                    // @ts-expect-error uselesss lint error
                    if (path.node.callee.name === 'require') {
                        if (path.node.arguments.length > 0 &&
                            // @ts-expect-error uselesss lint error
                            path.node.arguments[0].value === 'base64-js') {
                            featureSet.useBase64Conversion = true;
                            positionRecorder.addRecord('useBase64Conversion', getRecord(path));
                        }
                        if (path.node.arguments.length > 0 &&
                            // @ts-expect-error uselesss lint error
                            path.node.arguments[0].value === 'child_process') {
                            featureSet.useProcess = true;
                            positionRecorder.addRecord('useProcess', getRecord(path));
                        }
                        if (path.node.arguments.length > 0) {
                            // @ts-expect-error uselesss lint error
                            const importModuleName = path.node.arguments[0].value;
                            if (importModuleName === 'fs' ||
                                importModuleName === 'fs/promises' ||
                                importModuleName === 'path' ||
                                importModuleName === 'promise-fs' ||
                                importModuleName === 'stream') {
                                featureSet.useFileSystem = true;
                                positionRecorder.addRecord('useFileSystem', getRecord(path));
                            }
                        }
                        if (path.node.arguments.length > 0) {
                            // @ts-expect-error uselesss lint error
                            const moduleName = path.node.arguments[0].value;
                            if (moduleName === 'http' ||
                                moduleName === 'https' ||
                                moduleName === 'nodemailer' ||
                                moduleName === 'axios' ||
                                moduleName === 'request' ||
                                moduleName === 'node-fetch' ||
                                moduleName === 'got' ||
                                moduleName === 'dns' ||
                                moduleName === 'net' ||
                                moduleName === 'tls') {
                                featureSet.useNetwork = true;
                                positionRecorder.addRecord('useNetwork', getRecord(path));
                            }
                        }
                        if (path.node.arguments.length > 0) {
                            // @ts-expect-error uselesss lint error
                            const moduleName = path.node.arguments[0].value;
                            if (moduleName === 'crypto' || moduleName === 'zlib') {
                                featureSet.useEncryptAndEncode = true;
                                positionRecorder.addRecord('useEncryptAndEncode', getRecord(path));
                            }
                        }
                    }
                    if (isMemberExpression(path.node.callee) &&
                        // @ts-expect-error uselesss lint error
                        path.node.callee.object.name === 'os') {
                        featureSet.useOperatingSystem = true;
                        positionRecorder.addRecord('useOperatingSystem', getRecord(path));
                    }
                    // 检测 jQuery 网络调用: $.ajax(), $.get(), $.post(), $.getJSON()
                    if (isMemberExpression(path.node.callee)) {
                        const object = path.node.callee.object;
                        const property = path.node.callee.property;
                        // 检测 $ 对象
                        if (t.isIdentifier(object) && object.name === '$') {
                            if (t.isIdentifier(property)) {
                                const methodName = property.name.toLowerCase();
                                // jQuery 网络方法
                                if (['ajax', 'get', 'post', 'getjson', 'load'].includes(methodName)) {
                                    featureSet.useNetwork = true;
                                    positionRecorder.addRecord('useNetwork', getRecord(path));
                                }
                            }
                        }
                    }
                    // 检测浏览器 Base64 API: btoa() 和 atob()
                    if (t.isIdentifier(path.node.callee)) {
                        const calleeName = path.node.callee.name;
                        if (calleeName === 'btoa' || calleeName === 'atob') {
                            featureSet.useBase64Conversion = true;
                            positionRecorder.addRecord('useBase64Conversion', getRecord(path));
                        }
                        // 检测浏览器网络 API: fetch()
                        if (calleeName === 'fetch') {
                            featureSet.useNetwork = true;
                            positionRecorder.addRecord('useNetwork', getRecord(path));
                        }
                        // 检测浏览器 URL 编码 API: encodeURIComponent() 和 decodeURIComponent()
                        if (calleeName === 'encodeURIComponent' ||
                            calleeName === 'decodeURIComponent' ||
                            calleeName === 'encodeURI' ||
                            calleeName === 'decodeURI') {
                            featureSet.useEncryptAndEncode = true;
                            positionRecorder.addRecord('useEncryptAndEncode', getRecord(path));
                        }
                    }
                },
                StringLiteral: function (path) {
                    const content = path.node.value;
                    if (content === 'base64') {
                        featureSet.useBase64Conversion = true;
                        positionRecorder.addRecord('useBase64Conversion', getRecord(path));
                    }
                    if (content.length >= MAX_STRING_LENGTH) {
                        return;
                    }
                    {
                        const matchResult = content.match(IP_Pattern);
                        if (matchResult != null) {
                            featureSet.includeIP = true;
                            positionRecorder.addRecord('includeIP', getRecord(path));
                        }
                    }
                    {
                        const matchResult = content.match(base64_Pattern);
                        if (matchResult != null) {
                            featureSet.includeBase64String = true;
                        }
                    }
                    {
                        const matchResult = content.match(getDomainPattern());
                        if (matchResult != null) {
                            const domainType = getDomainsType(matchResult);
                            if (featureSet.includeDomain < domainType) {
                                featureSet.includeDomain = domainType;
                            }
                            for (const domain of matchResult) {
                                positionRecorder.addRecord('includeDomain', {
                                    filePath: targetJSFilePath,
                                    content: domain
                                });
                            }
                        }
                    }
                    {
                        const matchResult = content.match(SensitiveStringPattern);
                        if (matchResult != null) {
                            featureSet.includeSensitiveFiles = true;
                            positionRecorder.addRecord('includeSensitiveFiles', getRecord(path));
                        }
                    }
                },
                MemberExpression: function (path) {
                    if (path.get('object').isIdentifier({ name: 'process' }) &&
                        path.get('property').isIdentifier({ name: 'env' })) {
                        featureSet.useProcessEnv = true;
                        positionRecorder.addRecord('useProcessEnv', getRecord(path));
                    }
                    if (path.get('object').isIdentifier({ name: 'Buffer' }) &&
                        path.get('property').isIdentifier({ name: 'from' })) {
                        featureSet.useBuffer = true;
                        positionRecorder.addRecord('useBuffer', getRecord(path));
                    }
                },
                NewExpression: function (path) {
                    if (t.isIdentifier(path.node.callee)) {
                        const calleeName = path.node.callee.name;
                        if (calleeName === 'Buffer') {
                            featureSet.useBuffer = true;
                            positionRecorder.addRecord('useBuffer', getRecord(path));
                        }
                        // 检测浏览器网络 API: new XMLHttpRequest()
                        if (calleeName === 'XMLHttpRequest') {
                            featureSet.useNetwork = true;
                            positionRecorder.addRecord('useNetwork', getRecord(path));
                        }
                    }
                },
                ImportDeclaration: function (path) {
                    const moduleName = path.node.source.value;
                    if (path.node.source.value === 'base64-js') {
                        featureSet.useBase64Conversion = true;
                        positionRecorder.addRecord('useBase64Conversion', getRecord(path));
                    }
                    if (path.node.source.value === 'child_process') {
                        featureSet.useProcess = true;
                        positionRecorder.addRecord('useProcess', getRecord(path));
                    }
                    {
                        if (moduleName === 'fs' ||
                            moduleName === 'fs/promises' ||
                            moduleName === 'path' ||
                            moduleName === 'promise-fs' ||
                            moduleName === 'stream') {
                            featureSet.useFileSystem = true;
                            positionRecorder.addRecord('useFileSystem', getRecord(path));
                        }
                    }
                    {
                        if (moduleName === 'http' ||
                            moduleName === 'https' ||
                            moduleName === 'nodemailer' ||
                            moduleName === 'axios' ||
                            moduleName === 'request' ||
                            moduleName === 'node-fetch' ||
                            moduleName === 'got' ||
                            moduleName === 'dns' ||
                            moduleName === 'net' ||
                            moduleName === 'tls') {
                            featureSet.useNetwork = true;
                            positionRecorder.addRecord('useNetwork', getRecord(path));
                        }
                    }
                    {
                        if (moduleName === 'crypto' || moduleName === 'zlib') {
                            featureSet.useEncryptAndEncode = true;
                            positionRecorder.addRecord('useEncryptAndEncode', getRecord(path));
                        }
                    }
                },
                Identifier: function (path) {
                    if (path.node.name === 'eval') {
                        // 检查是否是 lodash 等常见库中的合法 eval 使用
                        // lodash 使用 eval 获取全局对象：g = g || Function("return this")() || (1,eval)("this");
                        const parent = path.parentPath;
                        let isLegitimateEval = false;
                        if (parent) {
                            // 检查是否是 (1,eval)("this") 模式（lodash 常见模式）
                            if (t.isSequenceExpression(parent.node) &&
                                parent.node.expressions.length === 2 &&
                                t.isNumericLiteral(parent.node.expressions[0]) &&
                                parent.node.expressions[0].value === 1) {
                                isLegitimateEval = true;
                            }
                            // 检查是否是 Function("return this")() || (1,eval)("this") 模式
                            else if (t.isLogicalExpression(parent.node) &&
                                parent.node.operator === '||') {
                                // 检查右侧是否是 (1,eval)("this") 模式
                                const right = parent.node.right;
                                if (t.isCallExpression(right) &&
                                    t.isSequenceExpression(right.callee) &&
                                    right.callee.expressions.length === 2 &&
                                    t.isNumericLiteral(right.callee.expressions[0]) &&
                                    right.callee.expressions[0].value === 1) {
                                    isLegitimateEval = true;
                                }
                            }
                            // 统一判断：检查是否是获取全局对象的模式 eval("this")
                            // 这是通用的获取全局对象模式，不特定于某个库或打包工具
                            if (!isLegitimateEval && parent && t.isCallExpression(parent.node)) {
                                const args = parent.node.arguments;
                                if (args.length === 1 &&
                                    t.isStringLiteral(args[0]) &&
                                    args[0].value === 'this') {
                                    // eval("this") 是获取全局对象的通用模式，认为是合法的
                                    isLegitimateEval = true;
                                }
                            }
                        }
                        if (!isLegitimateEval) {
                            featureSet.useEval = true;
                            positionRecorder.addRecord('useEval', getRecord(path));
                        }
                    }
                }
            });
        }
        catch (error) {
            yield logger.log('Current analyzed file is ' + targetJSFilePath);
            const errorObj = error;
            yield logger.log(`ERROR MESSAGE: ${errorObj.name}: ${errorObj.message}`);
            yield logger.log('ERROR STACK:' + errorObj.stack);
        }
        return featureSet;
    });
}
//# sourceMappingURL=AST.js.map