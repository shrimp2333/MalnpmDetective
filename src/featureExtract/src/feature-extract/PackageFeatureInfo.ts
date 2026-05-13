import path from 'path'
import promises from 'fs/promises'
import { getPackageJSONInfo, type PackageJSONInfo } from './PackageJSONInfo'
import { getAllJSFilesInInstallScript } from './GetInstallScripts'
import { extractFeaturesFromJSFileByAST } from './AST'
import { matchUseRegExp } from './RegExp'
import { PositionRecorder } from './PositionRecorder'
import { setPositionRecorder } from '../config'
import { getPackageFromDir } from '../util'
import { Logger } from '../Logger'
import { readScriptAnalysisResult, extractPackageNameFromPath, inferCategoryFromPath } from './ScriptAnalysisReader'
import { countRobustPypiStyleExtensions } from './fileExtensionCounts'

const ALLOWED_MAX_JS_SIZE = 2 * 1024 * 1024

export interface PackageFeatureInfo {
  includeIP: boolean
  useBase64Conversion: boolean
  includeBase64String: boolean
  includeDomain: number
  includeByteString: boolean
  useBuffer: boolean
  useEval: boolean
  useProcess: boolean
  useFileSystem: boolean
  useNetwork: boolean
  useProcessEnv: boolean
  useEncryptAndEncode: boolean
  useOperatingSystem: boolean
  includeSensitiveFiles: boolean
  installCommand: string[]
  executeJSFiles: string[]
  // Syntax error detection (when Babel parse fails)
  hasSyntaxError: boolean
  // Script analysis features
  hasMaliciousScript: boolean
  hasInstallScript: boolean
  packageJSONRiskScore: number
  /** LLM scriptAnalysis：name/version 等是否存在 Typosquatting / 依赖混淆风险 */
  potentialTyposquattingPacName: boolean

  /** 11 维混淆特征向量（替代原有的 includeSuspiciousObfuscate 和 obfuscationScore） */
  obfStringArray: boolean      // 字符串数组混淆
  obfPacker: boolean           // Packer 类：eval(p,a,c 形参函数) 或保守条件下的 eval(静态超长混淆字符串)
  obfArrayJoin: boolean         // 数组拼接混淆
  obfCommentChar: boolean      // 函数注释字符提取
  obfBase64Tamper: boolean     // Base64结果篡改
  obfDynamicMethod: boolean    // 动态方法调用
  obfBase64Exec: boolean       // Base64解码后执行
  obfHexModule: boolean        // Hex编码模块加载
  obfHexExec: boolean          // Hex混淆执行
  obfHexBuffer: boolean        // Hex字符串Buffer解码
  /** javascript-obfuscator 类整段壳（源码前缀启发式，见 ObfuscationDetector.scanJsObfuscatorShellPrefix） */
  obfJsShell: boolean

  /** 最小增量计数特征（见 incrementalFeatures.ts） */
  countChildProcessSpawn: number
  countChildProcessExec: number
  countChildProcessFork: number
  countChildProcessOther: number
  countFsRead: number
  countFsWrite: number
  countFsMeta: number
  countFsDanger: number
  countNetHttpHttps: number
  countNetFetch: number
  countNetDns: number
  countNetSocket: number
  countBufferFrom: number
  countBase64AtobBtoa: number
  countCryptoHash: number
  countStringEncoding: number
  countEvalLike: number
  countDynamicImport: number
  countRequireNonLiteral: number
  countUrlLikeStrings: number
  countIpLikeStrings: number
  /** 与 robust-pypi-detector 一致的 91 维后缀文件计数（顺序见 fileExtensionCounts.FILE_EXT_ROBUST_PYPI） */
  fileExtCounts: number[]
}

/**
 * Extract features from the npm package
 * @param packagePath the directory of the npm package, where there should be a package.json file
 * @param scriptAnalysisDir optional path to scriptAnalysis results directory
 * @param category optional category name (e.g., 'malicious' or 'benign'). If not provided, will be inferred from packagePath
 */
export async function getPackageFeatureInfo (
  packagePath: string,
  scriptAnalysisDir?: string,
  category?: string
): Promise<PackageFeatureInfo> {
  const positionRecorder = new PositionRecorder()
  const result: PackageFeatureInfo = {
    includeIP: false,
    useBase64Conversion: false,
    includeBase64String: false,
    includeByteString: false,
    includeDomain: 0,
    useBuffer: false,
    useEval: false,
    useProcess: false,
    useFileSystem: false,
    useNetwork: false,
    useProcessEnv: false,
    useEncryptAndEncode: false,
    useOperatingSystem: false,
    includeSensitiveFiles: false,
    installCommand: [],
    executeJSFiles: [],
    // Syntax error detection
    hasSyntaxError: false,
    // Script analysis features
    hasMaliciousScript: false,
    hasInstallScript: false,
    packageJSONRiskScore: 0,
    potentialTyposquattingPacName: false,
    // 11 维混淆特征向量
    obfStringArray: false,
    obfPacker: false,
    obfArrayJoin: false,
    obfCommentChar: false,
    obfBase64Tamper: false,
    obfDynamicMethod: false,
    obfBase64Exec: false,
    obfHexModule: false,
    obfHexExec: false,
    obfHexBuffer: false,
    obfJsShell: false,
    countChildProcessSpawn: 0,
    countChildProcessExec: 0,
    countChildProcessFork: 0,
    countChildProcessOther: 0,
    countFsRead: 0,
    countFsWrite: 0,
    countFsMeta: 0,
    countFsDanger: 0,
    countNetHttpHttps: 0,
    countNetFetch: 0,
    countNetDns: 0,
    countNetSocket: 0,
    countBufferFrom: 0,
    countBase64AtobBtoa: 0,
    countCryptoHash: 0,
    countStringEncoding: 0,
    countEvalLike: 0,
    countDynamicImport: 0,
    countRequireNonLiteral: 0,
    countUrlLikeStrings: 0,
    countIpLikeStrings: 0,
    fileExtCounts: []
  }
  
  try {
    // const packageJSONPath = path.join(packagePath, 'package', 'package.json')
    const actualPackagePath = await getPackageFromDir(packagePath)
    if (actualPackagePath !== '') {
      const packageJSONPath = path.join(actualPackagePath, 'package.json')
      await promises.access(packageJSONPath)
      const packageJSONInfo: PackageJSONInfo = await getPackageJSONInfo(packageJSONPath)
      // Copy installCommand and executeJSFiles for internal use
      result.installCommand = packageJSONInfo.installCommand
      result.executeJSFiles = packageJSONInfo.executeJSFiles
      // package.json 内脚本/元数据上的 IP、域名、网络命令等由其它管线负责；此处只读取 install 钩子与待执行 JS 路径
    }
    
  } catch (error) {
    Logger.error(`Cannot find package.json in ${packagePath}/package`)
  }

  // analyze JavaScript files in the install script
  await getAllJSFilesInInstallScript(result.executeJSFiles)

  async function traverseDir (dirPath: string) {
    if (path.basename(dirPath) === 'node_modules') {
      return
    }
    const dir = await promises.opendir(dirPath)
    for await (const dirent of dir) {
      const jsFilePath = path.join(dirPath, dirent.name)
      const isInstallScriptFile = result.executeJSFiles.findIndex(filePath => filePath === jsFilePath) >= 0
      if (dirent.isFile() && (dirent.name.endsWith('.js') || isInstallScriptFile)) {
        await new Promise((resolve) => {
          setTimeout(async () => {
            const targetJSFilePath = path.join(dirPath, dirent.name)
            const jsFileContent = await promises.readFile(targetJSFilePath, { encoding: 'utf-8' })
            const fileInfo = await promises.stat(targetJSFilePath)
            if (fileInfo.size <= ALLOWED_MAX_JS_SIZE) {
              await extractFeaturesFromJSFileByAST(jsFileContent, result, isInstallScriptFile, targetJSFilePath, positionRecorder)
              matchUseRegExp(jsFileContent, result, positionRecorder, targetJSFilePath)
            }
            resolve(true)
          }, 0)
        })
      } else if (dirent.isDirectory()) {
        await traverseDir(path.join(dirPath, dirent.name))
      }
    }
  }
  await traverseDir(packagePath)

  result.fileExtCounts = await countRobustPypiStyleExtensions(packagePath)
  
  // Load script analysis results if available
  if (scriptAnalysisDir) {
    try {
      const packageName = extractPackageNameFromPath(packagePath)
      Logger.debug(`[PackageFeatureInfo] Loading scriptAnalysis for package: ${packageName}, scriptAnalysisDir: ${scriptAnalysisDir}`)
      // readScriptAnalysisResult 会自动检测 scriptAnalysisDir 是否已经是完整路径
      // 如果是完整路径（包含 JSON 文件），会直接使用；否则会使用 category 参数
      const scriptAnalysisResult = await readScriptAnalysisResult(packageName, scriptAnalysisDir, category)
      
      if (scriptAnalysisResult) {
        Logger.debug(`[PackageFeatureInfo] Found scriptAnalysis result for ${packageName}: malicious=${scriptAnalysisResult.malicious}, has_install_script=${scriptAnalysisResult.has_install_script}, risk_score=${scriptAnalysisResult.risk_score}`)
        // Map scriptAnalysis fields to PackageFeatureInfo
        result.hasMaliciousScript = scriptAnalysisResult.malicious || false
        result.hasInstallScript = scriptAnalysisResult.has_install_script || false
        result.packageJSONRiskScore = scriptAnalysisResult.risk_score || 0
        result.potentialTyposquattingPacName = Boolean(
          scriptAnalysisResult.potential_typosquatting_pac_name ?? scriptAnalysisResult.has_typosquatting
        )
        
        // Record script analysis results
        if (result.hasMaliciousScript) {
          positionRecorder.addRecord('hasMaliciousScript', {
            filePath: scriptAnalysisResult.package_json_path || '',
            content: JSON.stringify({
              malicious_type: scriptAnalysisResult.malicious_type,
              risk_score: scriptAnalysisResult.risk_score,
              suspicious_fields_count: scriptAnalysisResult.suspicious_fields?.length || 0
            })
          })
        }
        
        if (result.hasInstallScript) {
          positionRecorder.addRecord('hasInstallScript', {
            filePath: scriptAnalysisResult.package_json_path || '',
            content: JSON.stringify({
              has_install_script: true,
              risk_score: scriptAnalysisResult.risk_score
            })
          })
        }

        if (result.potentialTyposquattingPacName) {
          positionRecorder.addRecord('potentialTyposquattingPacName', {
            filePath: scriptAnalysisResult.package_json_path || '',
            content: JSON.stringify({
              potential_typosquatting_pac_name: true,
              malicious_type: scriptAnalysisResult.malicious_type
            })
          })
        }
      }
    } catch (error) {
      Logger.error(`Failed to load script analysis results: ${error}`)
      // Continue without script analysis results
    }
  }
  
  setPositionRecorder(positionRecorder)
  return result
}
