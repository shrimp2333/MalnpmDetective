import path from 'path'
import promises from 'fs/promises'
import { Worker, parentPort, workerData } from 'worker_threads'
import { extractFeatureFromPackage } from '../../feature-extract'
import { getErrorInfo } from '../../util'
import { getConfig } from '../../config'
import { Logger } from '../../Logger'
import { readdirSync } from 'fs'
import { inferCategoryFromPath } from '../../feature-extract/ScriptAnalysisReader'

/**
 * Get the result of extracting features
 * @param fileName the name of the npm package
 * @param featurePosPath the absolute path to the feature position file
 * @returns the result of extracting features
 */
function getAnalyzeResult (fileName: string, featurePosPath: string): string {
  return `Finished extracting features of ${fileName}, recorded at ${featurePosPath}`
}

/**
 * Extract the features of a single npm package
 * @param packagePath the absolute path to npm package
 * @param featureDirPath the absolute directory path to save feature files
 * @param featurePosDirPath the absolute directory path to save feature position files
 * @param scriptAnalysisDir optional path to scriptAnalysis results directory
 * @returns the result of extracting features
 */
export async function analyzeSinglePackage (
  packagePath: string, 
  featureDirPath: string, 
  featurePosDirPath: string,
  scriptAnalysisDir?: string
) {
  const packageName = path.basename(packagePath)
  Logger.info(`Started extracting features of ${packageName}`)
  try {
    // 从包路径推断类别（malicious 或 benign）
    const category = scriptAnalysisDir ? inferCategoryFromPath(packagePath) : undefined
    const result = await extractFeatureFromPackage(packagePath, featureDirPath, scriptAnalysisDir, category)
    const featurePosPath = path.join(featurePosDirPath, `${packageName}.json`)
    Logger.info(getAnalyzeResult(packageName, featurePosPath))
    await promises.writeFile(featurePosPath, getConfig().positionRecorder!.serializeRecord())
    return result
  } catch (error) {
    Logger.error(`Failed extracting features of ${packageName}: ${getErrorInfo(error)}`)
    return null
  }
}

/**
 * Extract the features of all npm packages in the directory
 * @param packageDirPath the absolute directory path to npm package
 * @param featureDirPath the absolute directory path to save feature files
 * @param featurePosDirPath the absolute directory path to save feature position files
 * @param scriptAnalysisDir optional path to scriptAnalysis results directory
 */
export async function analyzePackages (
  packageDirPath: string, 
  featureDirPath: string, 
  featurePosDirPath: string,
  scriptAnalysisDir?: string
) {
  try { await promises.mkdir(featureDirPath) } catch (e) {}
  try { await promises.mkdir(featurePosDirPath) } catch (e) {}
  // const packagesPath = await getPackagesFromDir(packageDirPath)
  let packagesPath: string[] = []
  Logger.debug(`Scanning directory: ${packageDirPath}`)
  try {
    const entries = readdirSync(packageDirPath)
    Logger.debug(`Found ${entries.length} entries in directory`)
    for (const packagePath of entries) {
      const fullPath = path.join(packageDirPath, packagePath)
      try {
        const stat = await promises.stat(fullPath)
        if (stat.isDirectory()) {
          packagesPath.push(fullPath)
        }
      } catch (error) {
        Logger.error(`Error checking ${fullPath}: ${getErrorInfo(error as Error)}`)
      }
    }
    Logger.debug(`Found ${packagesPath.length} package directories`)
    if (packagesPath.length === 0) {
      Logger.debug(`No package directories found in ${packageDirPath}. Please check the directory structure.`)
    }
  } catch (error) {
    Logger.error(`Error reading directory ${packageDirPath}: ${getErrorInfo(error as Error)}`)
  }
  return packagesPath
}

export async function analyzePackagesMaster(
  packagesPath: string[], 
  featureDirPath: string, 
  featurePosDirPath: string,
  scriptAnalysisDir?: string
) {
  Logger.debug(`Starting feature extraction for ${packagesPath.length} packages`)
  if (packagesPath.length === 0) {
    Logger.debug('No packages to process. Exiting.')
    return
  }
  // const workersCount = os.cpus().length
  // FIXME: use 8 workers for now because of the memory limit, or the program will be killed
  const workersCount = 8
  const workload = Math.ceil(packagesPath.length / workersCount)
  Logger.debug(`Using ${workersCount} workers, ${workload} packages per worker`)
  const workers: Worker[] = []
  for (let i = 0; i < workersCount; i++) {
    const start = i * workload
    const end = start + workload
    const workerPackages = packagesPath.slice(start, end)
    Logger.debug(`Worker ${i} will process ${workerPackages.length} packages`)
    const worker = new Worker(__filename, {
      workerData: {
        workerId: i,
        packagesPath: workerPackages,
        featureDirPath,
        featurePosDirPath,
        scriptAnalysisDir
      }
    })
    workers.push(worker)
  }
  for (const worker of workers) {
    worker.on('exit', (exitCode: number) => {
      Logger.debug(`Worker stopped with exit code ${exitCode}`)
    })
  }
  // 等待所有 worker 完成
  await Promise.all(workers.map(worker => new Promise<void>((resolve) => {
    worker.on('exit', () => resolve())
  })))
  Logger.debug('All workers finished')
}

export async function analyzePackagesWorker() {
  const { workerId, packagesPath, featureDirPath, featurePosDirPath, scriptAnalysisDir } = workerData
  Logger.debug(`Worker ${workerId} started`)
  for (const packagePath of packagesPath) {
    await analyzeSinglePackage(packagePath, featureDirPath, featurePosDirPath, scriptAnalysisDir)
  }
  Logger.debug(`Worker ${workerId} finished`)
  if (parentPort) {
    parentPort.postMessage(`Worker ${workerId} finished`)
  }
}