/**
 * Script Analysis Reader
 * 
 * 读取 scriptAnalysis 结果文件，提取恶意脚本检测结果
 */

import fs from 'fs'
import path from 'path'
import { Logger } from '../Logger'

export interface ScriptAnalysisResult {
  package_name: string
  package_json_path: string
  malicious: boolean
  has_install_script: boolean
  /** 与 LLM 输出 potential_typosquatting_pac_name 对齐；旧结果可能仅有 has_typosquatting */
  potential_typosquatting_pac_name?: boolean
  has_typosquatting?: boolean
  malicious_type: string
  risk_score: number
  suspicious_fields: Array<{
    field: string
    content: string
    type: string
    description: string
    severity: string
  }>
  error: string | null
  analysis_time?: number
  progress?: string
}

/**
 * 从 scriptAnalysis 目录读取分析结果
 * @param packageName 包名（例如：backend-resources-10.0.1）
 * @param scriptAnalysisDir scriptAnalysis 结果目录路径（可能是基础目录或包含子目录的完整路径）
 * @param category 类别文件夹名称（例如：'malicious'、'benign' 或 'unzip_malicious'）。如果 scriptAnalysisDir 已经是完整路径，此参数会被忽略
 * @returns ScriptAnalysisResult 或 null（如果文件不存在）
 */
export async function readScriptAnalysisResult(
  packageName: string,
  scriptAnalysisDir: string,
  category?: string
): Promise<ScriptAnalysisResult | null> {
  try {
    // 检查 scriptAnalysisDir 是否存在
    if (!fs.existsSync(scriptAnalysisDir)) {
      Logger.error(`[ScriptAnalysisReader] Directory does not exist: ${scriptAnalysisDir}`)
      return null
    }
    
    let jsonFilePath: string
    
    // 检查 scriptAnalysisDir 是否已经包含子目录（例如：scriptAnalysis/unzip_malicious）
    // 如果目录中直接包含 JSON 文件，说明已经是完整路径
    let dirContents: string[]
    try {
      dirContents = fs.readdirSync(scriptAnalysisDir)
    } catch (error) {
      Logger.error(`[ScriptAnalysisReader] Error reading directory ${scriptAnalysisDir}: ${error}`)
      return null
    }
    
    const hasJsonFiles = dirContents.some(item => item.endsWith('.json'))
    
    if (hasJsonFiles) {
      // scriptAnalysisDir 已经是完整路径（例如：scriptAnalysis/unzip_malicious）
      jsonFilePath = path.join(scriptAnalysisDir, `${packageName}.json`)
      Logger.debug(`[ScriptAnalysisReader] Using direct path: ${jsonFilePath}`)
    } else {
      // scriptAnalysisDir 是基础目录，需要添加 category 子目录
      // 如果没有提供 category，尝试从 scriptAnalysisDir 路径推断
      let actualCategory = category
      if (!actualCategory) {
        // 尝试从 scriptAnalysisDir 路径推断（例如：.../scriptAnalysis/unzip_malicious -> unzip_malicious）
        const normalizedPath = path.normalize(scriptAnalysisDir)
        const parts = normalizedPath.split(path.sep)
        const lastPart = parts[parts.length - 1]
        // 如果最后一部分不是常见的 scriptAnalysis 目录名，可能是类别名
        if (lastPart !== 'scriptAnalysis' && lastPart !== 'data') {
          actualCategory = lastPart
        } else {
          // 默认使用 malicious
          actualCategory = 'malicious'
        }
      }
      jsonFilePath = path.join(scriptAnalysisDir, actualCategory, `${packageName}.json`)
      Logger.debug(`[ScriptAnalysisReader] Using category path: ${jsonFilePath} (category: ${actualCategory})`)
    }
    
    // 检查文件是否存在
    if (!fs.existsSync(jsonFilePath)) {
      Logger.debug(`[ScriptAnalysisReader] JSON file not found: ${jsonFilePath} (packageName: ${packageName})`)
      return null
    }
    
    // 读取并解析 JSON 文件
    const fileContent = await fs.promises.readFile(jsonFilePath, 'utf-8')
    const result: ScriptAnalysisResult = JSON.parse(fileContent)
    
    Logger.debug(`[ScriptAnalysisReader] Successfully loaded scriptAnalysis for ${packageName}: malicious=${result.malicious}, has_install_script=${result.has_install_script}, risk_score=${result.risk_score}`)
    return result
  } catch (error) {
    // 如果读取失败，返回 null
    Logger.error(`[ScriptAnalysisReader] Error reading scriptAnalysis for ${packageName}: ${error}`)
    return null
  }
}

/**
 * 从包路径提取包名
 * @param packagePath 包路径
 * @returns 包名
 */
export function extractPackageNameFromPath(packagePath: string): string {
  // 从路径中提取包名
  // 例如：
  // /path/to/backend-resources-10.0.1/package -> backend-resources-10.0.1
  // /path/to/backend-resources-10.0.1 -> backend-resources-10.0.1
  const normalizedPath = path.normalize(packagePath)
  const parts = normalizedPath.split(path.sep)
  
  // 如果最后一部分是 'package'，取倒数第二部分
  if (parts[parts.length - 1] === 'package' && parts.length > 1) {
    return parts[parts.length - 2]
  }
  
  // 否则取最后一部分
  return parts[parts.length - 1]
}

/**
 * 从包路径推断类别（malicious 或 benign）
 * 通过检查路径中是否包含 'malicious' 或 'benign' 关键字来判断
 * @param packagePath 包路径
 * @returns 类别名称（'malicious' 或 'benign'），如果无法推断则返回 'malicious'
 */
export function inferCategoryFromPath(packagePath: string): string {
  const normalizedPath = path.normalize(packagePath).toLowerCase()
  
  // 检查路径中是否包含 'benign'
  if (normalizedPath.includes('benign')) {
    return 'benign'
  }
  
  // 检查路径中是否包含 'malicious'
  if (normalizedPath.includes('malicious')) {
    return 'malicious'
  }
  
  // 默认返回 'malicious'（向后兼容）
  return 'malicious'
}

