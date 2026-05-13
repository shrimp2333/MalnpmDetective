var __awaiter = (this && this.__awaiter) || function (thisArg, _arguments, P, generator) {
    function adopt(value) { return value instanceof P ? value : new P(function (resolve) { resolve(value); }); }
    return new (P || (P = Promise))(function (resolve, reject) {
        function fulfilled(value) { try { step(generator.next(value)); } catch (e) { reject(e); } }
        function rejected(value) { try { step(generator["throw"](value)); } catch (e) { reject(e); } }
        function step(result) { result.done ? resolve(result.value) : adopt(result.value).then(fulfilled, rejected); }
        step((generator = generator.apply(thisArg, _arguments || [])).next());
    });
};
import path from 'path';
import promises from 'fs/promises';
import { Worker, parentPort, workerData } from 'worker_threads';
import { extractFeatureFromPackage } from '../../feature-extract';
import { getErrorInfo } from '../../util';
import { getConfig } from '../../config';
import { Logger } from '../../Logger';
import { readdirSync } from 'fs';
import { inferCategoryFromPath } from '../../feature-extract/ScriptAnalysisReader';
/**
 * Get the result of extracting features
 * @param fileName the name of the npm package
 * @param featurePosPath the absolute path to the feature position file
 * @returns the result of extracting features
 */
function getAnalyzeResult(fileName, featurePosPath) {
    return `Finished extracting features of ${fileName}, recorded at ${featurePosPath}`;
}
/**
 * Extract the features of a single npm package
 * @param packagePath the absolute path to npm package
 * @param featureDirPath the absolute directory path to save feature files
 * @param featurePosDirPath the absolute directory path to save feature position files
 * @param scriptAnalysisDir optional path to scriptAnalysis results directory
 * @returns the result of extracting features
 */
export function analyzeSinglePackage(packagePath, featureDirPath, featurePosDirPath, scriptAnalysisDir) {
    return __awaiter(this, void 0, void 0, function* () {
        // 从包路径推断类别（malicious 或 benign）
        const category = scriptAnalysisDir ? inferCategoryFromPath(packagePath) : undefined;
        const result = yield extractFeatureFromPackage(packagePath, featureDirPath, scriptAnalysisDir, category);
        // const packageName = path.basename(path.dirname(packagePath))
        const packageName = path.basename(packagePath);
        try {
            const featurePosPath = path.join(featurePosDirPath, `${packageName}.json`);
            // const featurePosPath = path.join(featurePosDirPath, `feature-positions.json`)
            Logger.info(getAnalyzeResult(packageName, featurePosPath));
            yield promises.writeFile(featurePosPath, getConfig().positionRecorder.serializeRecord());
            return result;
        }
        catch (error) {
            Logger.error(getErrorInfo(error));
            return null;
        }
    });
}
/**
 * Extract the features of all npm packages in the directory
 * @param packageDirPath the absolute directory path to npm package
 * @param featureDirPath the absolute directory path to save feature files
 * @param featurePosDirPath the absolute directory path to save feature position files
 * @param scriptAnalysisDir optional path to scriptAnalysis results directory
 */
export function analyzePackages(packageDirPath, featureDirPath, featurePosDirPath, scriptAnalysisDir) {
    return __awaiter(this, void 0, void 0, function* () {
        try {
            yield promises.mkdir(featureDirPath);
        }
        catch (e) { }
        try {
            yield promises.mkdir(featurePosDirPath);
        }
        catch (e) { }
        // const packagesPath = await getPackagesFromDir(packageDirPath)
        let packagesPath = [];
        Logger.info(`Scanning directory: ${packageDirPath}`);
        try {
            const entries = readdirSync(packageDirPath);
            Logger.info(`Found ${entries.length} entries in directory`);
            for (const packagePath of entries) {
                const fullPath = path.join(packageDirPath, packagePath);
                try {
                    const stat = yield promises.stat(fullPath);
                    if (stat.isDirectory()) {
                        packagesPath.push(fullPath);
                    }
                }
                catch (error) {
                    Logger.error(`Error checking ${fullPath}: ${getErrorInfo(error)}`);
                }
            }
            Logger.info(`Found ${packagesPath.length} package directories`);
            if (packagesPath.length === 0) {
                Logger.warning(`No package directories found in ${packageDirPath}. Please check the directory structure.`);
            }
        }
        catch (error) {
            Logger.error(`Error reading directory ${packageDirPath}: ${getErrorInfo(error)}`);
        }
        return packagesPath;
    });
}
export function analyzePackagesMaster(packagesPath, featureDirPath, featurePosDirPath, scriptAnalysisDir) {
    return __awaiter(this, void 0, void 0, function* () {
        Logger.info(`Starting feature extraction for ${packagesPath.length} packages`);
        if (packagesPath.length === 0) {
            Logger.warning('No packages to process. Exiting.');
            return;
        }
        // const workersCount = os.cpus().length
        // FIXME: use 8 workers for now because of the memory limit, or the program will be killed
        const workersCount = 8;
        const workload = Math.ceil(packagesPath.length / workersCount);
        Logger.info(`Using ${workersCount} workers, ${workload} packages per worker`);
        const workers = [];
        for (let i = 0; i < workersCount; i++) {
            const start = i * workload;
            const end = start + workload;
            const workerPackages = packagesPath.slice(start, end);
            Logger.info(`Worker ${i} will process ${workerPackages.length} packages`);
            const worker = new Worker(__filename, {
                workerData: {
                    workerId: i,
                    packagesPath: workerPackages,
                    featureDirPath,
                    featurePosDirPath,
                    scriptAnalysisDir
                }
            });
            workers.push(worker);
        }
        for (const worker of workers) {
            worker.on('exit', (exitCode) => {
                Logger.info(`Worker stopped with exit code ${exitCode}`);
            });
        }
        // 等待所有 worker 完成
        yield Promise.all(workers.map(worker => new Promise((resolve) => {
            worker.on('exit', () => resolve());
        })));
        Logger.info('All workers finished');
    });
}
export function analyzePackagesWorker() {
    return __awaiter(this, void 0, void 0, function* () {
        const { workerId, packagesPath, featureDirPath, featurePosDirPath, scriptAnalysisDir } = workerData;
        Logger.info(`Worker ${workerId} started`);
        for (const packagePath of packagesPath) {
            yield analyzeSinglePackage(packagePath, featureDirPath, featurePosDirPath, scriptAnalysisDir);
        }
        Logger.info(`Worker ${workerId} finished`);
        if (parentPort) {
            parentPort.postMessage(`Worker ${workerId} finished`);
        }
    });
}
//# sourceMappingURL=PackageAnalyzer.js.map