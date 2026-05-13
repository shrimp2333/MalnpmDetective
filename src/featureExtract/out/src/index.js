var __awaiter = (this && this.__awaiter) || function (thisArg, _arguments, P, generator) {
    function adopt(value) { return value instanceof P ? value : new P(function (resolve) { resolve(value); }); }
    return new (P || (P = Promise))(function (resolve, reject) {
        function fulfilled(value) { try { step(generator.next(value)); } catch (e) { reject(e); } }
        function rejected(value) { try { step(generator["throw"](value)); } catch (e) { reject(e); } }
        function step(result) { result.done ? resolve(result.value) : adopt(result.value).then(fulfilled, rejected); }
        step((generator = generator.apply(thisArg, _arguments || [])).next());
    });
};
import { accessSync, constants } from 'fs';
import { isMainThread } from 'worker_threads';
import { Logger } from './Logger';
import { analyzeSinglePackage, analyzePackages, analyzePackagesMaster, analyzePackagesWorker } from './programs/AnalyzePackage/PackageAnalyzer';
function showUsage() {
    Logger.info(`node main.js [-p, -d] [$package_path, $package_dir_path] $feature_dir_path $feature_pos_dir_path [$script_analysis_dir].
\t$package_path is absolute path to the npm package which should have a file named package.json.
\t$package_dir_path is absolute path to the parent directory of the npm package which should have a file named package.json.
\t$feature_dir_path is absolute path to the parent directory of the feature files.
\t$feature_pos_dir_path is absolute path to the parent directory of the feature position files.
\t$script_analysis_dir (optional) is absolute path to the scriptAnalysis results directory (e.g., /path/to/scriptAnalysis).`);
}
function main() {
    return __awaiter(this, void 0, void 0, function* () {
        // 支持 5 个参数（不含 scriptAnalysisDir）或 6 个参数（含 scriptAnalysisDir）
        if (process.argv.length === 6 || process.argv.length === 7) {
            const option = process.argv[2];
            const packageOrDirPath = process.argv[3];
            const featureDirPath = process.argv[4];
            const featurePosDirPath = process.argv[5];
            const scriptAnalysisDir = process.argv[6]; // 可选参数
            Logger.info(`Starting feature extraction with options:`);
            Logger.info(`  Option: ${option}`);
            Logger.info(`  Package/Dir Path: ${packageOrDirPath}`);
            Logger.info(`  Feature Dir Path: ${featureDirPath}`);
            Logger.info(`  Feature Position Dir Path: ${featurePosDirPath}`);
            Logger.info(`  Script Analysis Dir: ${scriptAnalysisDir || 'not provided'}`);
            try {
                if (option === '-d') {
                    accessSync(packageOrDirPath, constants.F_OK | constants.R_OK);
                    const packagesPath = yield analyzePackages(packageOrDirPath, featureDirPath, featurePosDirPath, scriptAnalysisDir);
                    yield analyzePackagesMaster(packagesPath, featureDirPath, featurePosDirPath, scriptAnalysisDir);
                    return;
                }
                else if (option === '-p') {
                    accessSync(packageOrDirPath, constants.F_OK | constants.R_OK);
                    yield analyzeSinglePackage(packageOrDirPath, featureDirPath, featurePosDirPath, scriptAnalysisDir);
                }
                else {
                    throw new Error('Invalid option. Please use -p or -d.');
                }
            }
            catch (error) {
                Logger.error(`Error: ${error.message}`);
                Logger.error(`Stack: ${error.stack}`);
            }
        }
        else {
            Logger.error(`Invalid number of arguments: ${process.argv.length - 2} (expected 4 or 5)`);
            Logger.error(`Arguments: ${process.argv.slice(2).join(' ')}`);
            showUsage();
        }
    });
}
if (isMainThread) {
    main();
}
else {
    analyzePackagesWorker();
}
//# sourceMappingURL=index.js.map