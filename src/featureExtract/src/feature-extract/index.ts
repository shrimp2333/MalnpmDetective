import path from 'path'
import promises from 'fs/promises'
import { stringify } from 'csv-stringify/sync'
import { getPackageFeatureInfo, type PackageFeatureInfo } from './PackageFeatureInfo'
import { inferCategoryFromPath } from './ScriptAnalysisReader'
import { FILE_EXT_ROBUST_PYPI } from './fileExtensionCounts'

/**
 * Extract features from the npm package and save the features to the feature file
 * @param packagePath the directory of the npm package, where there should be a package.json file
 * @param featureDirPath directory of saving feature files
 * @param scriptAnalysisDir optional path to scriptAnalysis results directory
 * @param category optional category name (e.g., 'malicious' or 'benign'). If not provided, will be inferred from packagePath
 * @returns the path of the feature file and feature information
 */
export async function extractFeatureFromPackage (
  packagePath: string,
  featureDirPath: string,
  scriptAnalysisDir?: string,
  category?: string
) {
  // 如果没有提供 category，从路径推断
  const inferredCategory = category || (scriptAnalysisDir ? inferCategoryFromPath(packagePath) : undefined)
  const result: PackageFeatureInfo = await getPackageFeatureInfo(packagePath, scriptAnalysisDir, inferredCategory)
  // const packageName = path.basename(path.dirname(packagePath))
  const packageName = path.basename(packagePath)
  const csvPath = path.join(featureDirPath, `${packageName}.csv`)
  const featureArr: Array<[string, number | boolean]> = []
  featureArr.push(['includeIP', result.includeIP])
  featureArr.push(['useBase64Conversion', result.useBase64Conversion])
  featureArr.push(['includeBase64String', result.includeBase64String])
  featureArr.push(['includeByteString', result.includeByteString])
  featureArr.push(['includeDomain', result.includeDomain])
  featureArr.push(['useBuffer', result.useBuffer])
  featureArr.push(['useEval', result.useEval])
  featureArr.push(['useProcess', result.useProcess])
  featureArr.push(['useFileSystem', result.useFileSystem])
  featureArr.push(['useNetwork', result.useNetwork])
  featureArr.push(['useProcessEnv', result.useProcessEnv])
  featureArr.push(['containSuspicousString', result.includeSensitiveFiles])
  featureArr.push(['useEncryptAndEncode', result.useEncryptAndEncode])
  featureArr.push(['useOperatingSystem', result.useOperatingSystem])
  // 11 维混淆特征向量（替代原有的 includeSuspiciousObfuscate 和 obfuscation_score）
  featureArr.push(['obfStringArray', result.obfStringArray])
  featureArr.push(['obfPacker', result.obfPacker])
  featureArr.push(['obfArrayJoin', result.obfArrayJoin])
  featureArr.push(['obfCommentChar', result.obfCommentChar])
  featureArr.push(['obfBase64Tamper', result.obfBase64Tamper])
  featureArr.push(['obfDynamicMethod', result.obfDynamicMethod])
  featureArr.push(['obfBase64Exec', result.obfBase64Exec])
  featureArr.push(['obfHexModule', result.obfHexModule])
  featureArr.push(['obfHexExec', result.obfHexExec])
  featureArr.push(['obfHexBuffer', result.obfHexBuffer])
  featureArr.push(['obfJsShell', result.obfJsShell])
  featureArr.push(['hasSyntaxError', result.hasSyntaxError])
  // Script analysis features
  featureArr.push(['hasMaliciousScript', result.hasMaliciousScript])
  featureArr.push(['hasInstallScript', result.hasInstallScript])
  featureArr.push(['packageJSONRiskScore', result.packageJSONRiskScore])
  featureArr.push(['potentialTyposquattingPacName', result.potentialTyposquattingPacName])
  // 最小增量计数特征（与 incrementalFeatures / AST 一致）
  featureArr.push(['count_child_process_spawn', result.countChildProcessSpawn])
  featureArr.push(['count_child_process_exec', result.countChildProcessExec])
  featureArr.push(['count_child_process_fork', result.countChildProcessFork])
  featureArr.push(['count_child_process_other', result.countChildProcessOther])
  featureArr.push(['count_fs_read', result.countFsRead])
  featureArr.push(['count_fs_write', result.countFsWrite])
  featureArr.push(['count_fs_meta', result.countFsMeta])
  featureArr.push(['count_fs_danger', result.countFsDanger])
  featureArr.push(['count_net_http_https', result.countNetHttpHttps])
  featureArr.push(['count_net_fetch', result.countNetFetch])
  featureArr.push(['count_net_dns', result.countNetDns])
  featureArr.push(['count_net_socket', result.countNetSocket])
  featureArr.push(['count_buffer_from', result.countBufferFrom])
  featureArr.push(['count_base64_atob_btoa', result.countBase64AtobBtoa])
  featureArr.push(['count_crypto_hash', result.countCryptoHash])
  featureArr.push(['count_string_encoding', result.countStringEncoding])
  featureArr.push(['count_eval_like', result.countEvalLike])
  featureArr.push(['count_dynamic_import', result.countDynamicImport])
  featureArr.push(['count_require_non_literal', result.countRequireNonLiteral])
  featureArr.push(['count_url_like_strings', result.countUrlLikeStrings])
  featureArr.push(['count_ip_like_strings', result.countIpLikeStrings])
  for (let i = 0; i < FILE_EXT_ROBUST_PYPI.length; i++) {
    const v = result.fileExtCounts[i] ?? 0
    featureArr.push([`.${FILE_EXT_ROBUST_PYPI[i]}`, v])
  }
  await new Promise(resolve => {
    setTimeout(async () => {
      await promises.writeFile(csvPath, stringify(featureArr, {
        cast: {
          boolean: function (value) {
            if (value) {
              return 'true'
            }
            return 'false'
          }
        }
      }))
      resolve(true)
    })
  })
  return {
    csvPath,
    featureInfo: result
  }
}
