import { accessSync, constants } from 'fs'
import { Worker, isMainThread, parentPort, workerData } from 'worker_threads'
import { Logger } from './Logger'
import { analyzeSinglePackage, analyzePackages, analyzePackagesMaster, analyzePackagesWorker } from './programs/AnalyzePackage/PackageAnalyzer'

function showUsage () {
  Logger.info(
`node main.js [-p, -d] [$package_path, $package_dir_path] $feature_dir_path $feature_pos_dir_path [$script_analysis_dir].
\t$package_path is absolute path to the npm package which should have a file named package.json.
\t$package_dir_path is absolute path to the parent directory of the npm package which should have a file named package.json.
\t$feature_dir_path is absolute path to the parent directory of the feature files.
\t$feature_pos_dir_path is absolute path to the parent directory of the feature position files.
\t$script_analysis_dir (optional) is absolute path to the scriptAnalysis results directory (e.g., /path/to/scriptAnalysis).`
  )
}

async function main () {
  // 支持 5 个参数（不含 scriptAnalysisDir）或 6 个参数（含 scriptAnalysisDir）
  if (process.argv.length === 6 || process.argv.length === 7) {
    const option = process.argv[2]
    const packageOrDirPath = process.argv[3]
    const featureDirPath = process.argv[4]
    const featurePosDirPath = process.argv[5]
    const scriptAnalysisDir = process.argv[6] // 可选参数
    Logger.debug(`Starting feature extraction with options:`)
    Logger.debug(`  Option: ${option}`)
    Logger.debug(`  Package/Dir Path: ${packageOrDirPath}`)
    Logger.debug(`  Feature Dir Path: ${featureDirPath}`)
    Logger.debug(`  Feature Position Dir Path: ${featurePosDirPath}`)
    Logger.debug(`  Script Analysis Dir: ${scriptAnalysisDir || 'not provided'}`)
    try {
      if (option === '-d') {
        accessSync(packageOrDirPath, constants.F_OK | constants.R_OK)
        const packagesPath = await analyzePackages(packageOrDirPath, featureDirPath, featurePosDirPath, scriptAnalysisDir)
        await analyzePackagesMaster(packagesPath, featureDirPath, featurePosDirPath, scriptAnalysisDir)
        return
      } else if (option === '-p') {
        accessSync(packageOrDirPath, constants.F_OK | constants.R_OK)
        await analyzeSinglePackage(packageOrDirPath, featureDirPath, featurePosDirPath, scriptAnalysisDir)
      } else {
        throw new Error('Invalid option. Please use -p or -d.')
      }
    } catch (error) {
      Logger.error(`Error: ${(error as Error).message}`)
      Logger.error(`Stack: ${(error as Error).stack}`)
    }
  } else {
    Logger.error(`Invalid number of arguments: ${process.argv.length - 2} (expected 4 or 5)`)
    Logger.error(`Arguments: ${process.argv.slice(2).join(' ')}`)
    showUsage()
  }
}

if (isMainThread) {
  main()
} else {
  analyzePackagesWorker()
}
