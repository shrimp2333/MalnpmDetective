/* eslint-disable no-lone-blocks */
import path from 'path'
import { parse } from '@babel/core'
import traverse from '@babel/traverse'
import { type PackageFeatureInfo } from './PackageFeatureInfo'
import { isMemberExpression } from '@babel/types'
import * as t from '@babel/types'
import {
  base64_Pattern,
  getDomainPattern,
  IP_Pattern,
  SensitiveStringPattern,
  getDomainsType
} from './Patterns'
import { getFileLogger } from '../FileLogger'
import { type PositionRecorder, type Record } from './PositionRecorder'
import { detectSuspiciousObfuscation, expressionIsSuspiciousEvalStringPayload } from './ObfuscationDetector'
import { applyIncrementalFeaturesAst, countUrlAndIpInJsCode } from './incrementalFeatures'

const MAX_STRING_LENGTH = 66875

/**
 * Analyze the JavaScript code by AST and extract the feature information.
 * @param code JavaScript code
 * @param featureSet feature information
 * @param isInstallScript whether the JavaScript file name is present in install script
 * @param targetJSFilePath current analyzed file path
 * @param positionRecorder feature position recorder
 * @returns feature information
 */
export async function extractFeaturesFromJSFileByAST (
  code: string,
  featureSet: PackageFeatureInfo,
  isInstallScript: boolean,
  targetJSFilePath: string,
  positionRecorder: PositionRecorder
): Promise<PackageFeatureInfo> {
  function getRecord (path: any) {
    return {
      filePath: targetJSFilePath,
      content: path.node.loc
    } as Record
  }

  const logger = await getFileLogger()
  let ast: any
  
  try {
    // 解析 AST，Babel 默认会保留注释，但标识符节点不包含注释信息
    // 因此注释不会影响标识符名称的匹配
    ast = parse(code, {
      sourceType: 'unambiguous'
    })
    
    // 检测可疑混淆代码，填充 11 维混淆特征向量
    const obfuscationFeatures = detectSuspiciousObfuscation(ast, code)

    // 直接设置混淆特征（替代原有的综合评分）
    if (obfuscationFeatures.metrics.stringArrayObfuscation) {
      featureSet.obfStringArray = true
    }
    if (obfuscationFeatures.metrics.packerPattern) {
      featureSet.obfPacker = true
    }
    if (obfuscationFeatures.metrics.arrayJoinObfuscation) {
      featureSet.obfArrayJoin = true
    }
    if (obfuscationFeatures.metrics.commentCharExtraction) {
      featureSet.obfCommentChar = true
    }
    if (obfuscationFeatures.metrics.base64Tampering) {
      featureSet.obfBase64Tamper = true
    }
    if (obfuscationFeatures.metrics.dynamicMethodCall) {
      featureSet.obfDynamicMethod = true
    }
    if (obfuscationFeatures.metrics.base64DecodeThenExecute) {
      featureSet.obfBase64Exec = true
    }
    if (obfuscationFeatures.metrics.hexEncodedModuleLoading) {
      featureSet.obfHexModule = true
    }
    if (obfuscationFeatures.metrics.hexObfuscatedExecution) {
      featureSet.obfHexExec = true
    }
    if (obfuscationFeatures.metrics.hexStringBufferDecode) {
      featureSet.obfHexBuffer = true
    }
    if (obfuscationFeatures.metrics.jsObfuscatorShell) {
      featureSet.obfJsShell = true
    }

    // 记录混淆检测结果（用于调试）
    if (obfuscationFeatures.isSuspiciousObfuscated) {
      positionRecorder.addRecord('obfStringArray', {
        filePath: targetJSFilePath,
        content: JSON.stringify({
          types: obfuscationFeatures.obfuscationTypes,
          metrics: obfuscationFeatures.metrics,
          isInstallScript: isInstallScript
        })
      })
    }

    applyIncrementalFeaturesAst(ast, featureSet)
    countUrlAndIpInJsCode(code, featureSet)
  } catch (error) {
    await logger.log('Current analyzed file is ' + targetJSFilePath)
    const errorObj = error as Error
    await logger.log(`ERROR MESSAGE: ${errorObj.name}: ${errorObj.message}`)
    await logger.log('ERROR STACK:' + errorObj.stack)
    // Mark as having syntax error (Babel parse failed)
    featureSet.hasSyntaxError = true
    positionRecorder.addRecord('hasSyntaxError', {
      filePath: targetJSFilePath,
      content: errorObj.message
    })
  }
  try {
    traverse(ast, {
      CallExpression: function (path) {
        // @ts-expect-error uselesss lint error
        if (path.node.callee.name === 'require') {
          if (
            path.node.arguments.length > 0 &&
            // @ts-expect-error uselesss lint error
            path.node.arguments[0].value === 'base64-js'
          ) {
            featureSet.useBase64Conversion = true
            positionRecorder.addRecord('useBase64Conversion', getRecord(path))
          }
          if (
            path.node.arguments.length > 0 &&
            // @ts-expect-error uselesss lint error
            path.node.arguments[0].value === 'child_process'
          ) {
            featureSet.useProcess = true
            positionRecorder.addRecord('useProcess', getRecord(path))
          }
          if (path.node.arguments.length > 0) {
            // @ts-expect-error uselesss lint error
            const importModuleName = path.node.arguments[0].value
            if (
              importModuleName === 'fs' ||
              importModuleName === 'fs/promises' ||
              importModuleName === 'path' ||
              importModuleName === 'promise-fs' ||
              importModuleName === 'stream'
            ) {
              featureSet.useFileSystem = true
              positionRecorder.addRecord('useFileSystem', getRecord(path))
            }
          }
          if (path.node.arguments.length > 0) {
            // @ts-expect-error uselesss lint error
            const moduleName = path.node.arguments[0].value as string
            if (
              moduleName === 'http' ||
              moduleName === 'https' ||
              moduleName === 'nodemailer' ||
              moduleName === 'axios' ||
              moduleName === 'request' ||
              moduleName === 'node-fetch' ||
              moduleName === 'got' ||
              moduleName === 'dns' ||
              moduleName === 'net' ||
              moduleName === 'tls'
            ) {
              featureSet.useNetwork = true
              positionRecorder.addRecord('useNetwork', getRecord(path))
            }
          }
          if (path.node.arguments.length > 0) {
            // @ts-expect-error uselesss lint error
            const moduleName = path.node.arguments[0].value as string
            if (moduleName === 'crypto' || moduleName === 'zlib') {
              featureSet.useEncryptAndEncode = true
              positionRecorder.addRecord('useEncryptAndEncode', getRecord(path))
            }
          }
        }
        if (
          isMemberExpression(path.node.callee) &&
          // @ts-expect-error uselesss lint error
          path.node.callee.object.name === 'os'
        ) {
          featureSet.useOperatingSystem = true
          positionRecorder.addRecord('useOperatingSystem', getRecord(path))
        }
        // 检测 jQuery 网络调用: $.ajax(), $.get(), $.post(), $.getJSON()
        if (isMemberExpression(path.node.callee)) {
          const object = path.node.callee.object
          const property = path.node.callee.property
          // 检测 $ 对象
          if (t.isIdentifier(object) && object.name === '$') {
            if (t.isIdentifier(property)) {
              const methodName = property.name.toLowerCase()
              // jQuery 网络方法
              if (['ajax', 'get', 'post', 'getjson', 'load'].includes(methodName)) {
                featureSet.useNetwork = true
                positionRecorder.addRecord('useNetwork', getRecord(path))
              }
            }
          }
        }
        // 检测浏览器 Base64 API: btoa() 和 atob()
        if (t.isIdentifier(path.node.callee)) {
          const calleeName = path.node.callee.name
          if (calleeName === 'btoa' || calleeName === 'atob') {
            featureSet.useBase64Conversion = true
            positionRecorder.addRecord('useBase64Conversion', getRecord(path))
          }
          // 检测浏览器网络 API: fetch()
          if (calleeName === 'fetch') {
            featureSet.useNetwork = true
            positionRecorder.addRecord('useNetwork', getRecord(path))
          }
          // 检测浏览器 URL 编码 API: encodeURIComponent() 和 decodeURIComponent()
          if (calleeName === 'encodeURIComponent' || 
              calleeName === 'decodeURIComponent' ||
              calleeName === 'encodeURI' ||
              calleeName === 'decodeURI') {
            featureSet.useEncryptAndEncode = true
            positionRecorder.addRecord('useEncryptAndEncode', getRecord(path))
          }
        }
      },
      StringLiteral: function (path) {
        const content = path.node.value
        if (content === 'base64') {
          featureSet.useBase64Conversion = true
          positionRecorder.addRecord('useBase64Conversion', getRecord(path))
        }
        if (content.length >= MAX_STRING_LENGTH) {
          return
        }
        {
          const matchResult = content.match(IP_Pattern)
          if (matchResult != null) {
            featureSet.includeIP = true
            positionRecorder.addRecord('includeIP', getRecord(path))
          }
        }
        {
          const matchResult = content.match(base64_Pattern)
          if (matchResult != null) {
            featureSet.includeBase64String = true
          }
        }
        {
          const matchResult = content.match(getDomainPattern())
          if (matchResult != null) {
            const domainType = getDomainsType(matchResult)
            if (featureSet.includeDomain < domainType) {
              featureSet.includeDomain = domainType
            }
            for (const domain of matchResult) {
              positionRecorder.addRecord('includeDomain', {
                filePath: targetJSFilePath,
                content: domain
              })
            }
          }
        }
        {
          const matchResult = content.match(SensitiveStringPattern)
          if (matchResult != null) {
            featureSet.includeSensitiveFiles = true
            positionRecorder.addRecord('includeSensitiveFiles', getRecord(path))
          }
        }
      },
      MemberExpression: function (path) {
        if (
          path.get('object').isIdentifier({ name: 'process' }) &&
          path.get('property').isIdentifier({ name: 'env' })
        ) {
          featureSet.useProcessEnv = true
          positionRecorder.addRecord('useProcessEnv', getRecord(path))
        }
        if (
          path.get('object').isIdentifier({ name: 'Buffer' }) &&
          path.get('property').isIdentifier({ name: 'from' })
        ) {
          featureSet.useBuffer = true
          positionRecorder.addRecord('useBuffer', getRecord(path))
        }
      },
      NewExpression: function (path) {
        if (t.isIdentifier(path.node.callee)) {
          const calleeName = path.node.callee.name
          if (calleeName === 'Buffer') {
            featureSet.useBuffer = true
            positionRecorder.addRecord('useBuffer', getRecord(path))
          }
          // 检测浏览器网络 API: new XMLHttpRequest()
          if (calleeName === 'XMLHttpRequest') {
            featureSet.useNetwork = true
            positionRecorder.addRecord('useNetwork', getRecord(path))
          }
        }
      },
      ImportDeclaration: function (path) {
        const moduleName = path.node.source.value
        if (path.node.source.value === 'base64-js') {
          featureSet.useBase64Conversion = true
          positionRecorder.addRecord('useBase64Conversion', getRecord(path))
        }
        if (path.node.source.value === 'child_process') {
          featureSet.useProcess = true
          positionRecorder.addRecord('useProcess', getRecord(path))
        }
        {
          if (
            moduleName === 'fs' ||
            moduleName === 'fs/promises' ||
            moduleName === 'path' ||
            moduleName === 'promise-fs' ||
            moduleName === 'stream'


          ) {
            featureSet.useFileSystem = true
            positionRecorder.addRecord('useFileSystem', getRecord(path))
          }
        }
        {
          if (
            moduleName === 'http' ||
            moduleName === 'https' ||
            moduleName === 'nodemailer' ||
            moduleName === 'axios' ||
            moduleName === 'request' ||
            moduleName === 'node-fetch' ||
            moduleName === 'got' ||
            moduleName === 'dns' ||
            moduleName === 'net' ||
            moduleName === 'tls'
            
          ) {
            featureSet.useNetwork = true
            positionRecorder.addRecord('useNetwork', getRecord(path))
          }
        }
        {
          if (moduleName === 'crypto' || moduleName === 'zlib') {
            featureSet.useEncryptAndEncode = true
            positionRecorder.addRecord('useEncryptAndEncode', getRecord(path))
          }
        }
      },
      Identifier: function (path) {
        if (path.node.name === 'eval') {
          // 简化策略：只检测 Packer 模式的 eval，不再标记普通 eval 调用
          // 与 ObfuscationDetector.ts 保持一致，减少误报
          const parent = path.parentPath
          
          // 检查是否是 Packer 模式：eval(function(p,a,c,k,e,d){...}) 或与 ObfuscationDetector 一致的 eval 静态字符串载荷
          if (parent && t.isCallExpression(parent.node) && parent.node.arguments.length > 0) {
            const firstArg = parent.node.arguments[0]
            let funcNode: t.FunctionExpression | t.ArrowFunctionExpression | null = null
            
            if (t.isFunctionExpression(firstArg) || t.isArrowFunctionExpression(firstArg)) {
              funcNode = firstArg
            } else if (t.isCallExpression(firstArg)) {
              const callee = firstArg.callee
              if (t.isFunctionExpression(callee) || t.isArrowFunctionExpression(callee)) {
                funcNode = callee
              }
            }
            
            if (funcNode) {
              const params = funcNode.params
              // Packer 典型参数：4-6个参数，包含 p,a,c
              if (params.length >= 4 && params.length <= 6) {
                const paramNames = params
                  .map(p => t.isIdentifier(p) ? p.name : '')
                  .filter(name => name.length > 0)
                
                if (paramNames.includes('p') && paramNames.includes('a') && paramNames.includes('c')) {
                  // 只标记 Packer 模式的 eval
                  featureSet.useEval = true
                  positionRecorder.addRecord('useEval', getRecord(path))
                }
              }
            } else if (t.isExpression(firstArg) && expressionIsSuspiciousEvalStringPayload(firstArg)) {
              featureSet.useEval = true
              positionRecorder.addRecord('useEval', getRecord(path))
            }
          }
        }
      }
    })
  } catch (error) {
    await logger.log('Current analyzed file is ' + targetJSFilePath)
    const errorObj = error as Error
    await logger.log(`ERROR MESSAGE: ${errorObj.name}: ${errorObj.message}`)
    await logger.log('ERROR STACK:' + errorObj.stack)
  }

  return featureSet
}
