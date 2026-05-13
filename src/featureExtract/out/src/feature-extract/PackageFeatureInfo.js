var __awaiter = (this && this.__awaiter) || function (thisArg, _arguments, P, generator) {
    function adopt(value) { return value instanceof P ? value : new P(function (resolve) { resolve(value); }); }
    return new (P || (P = Promise))(function (resolve, reject) {
        function fulfilled(value) { try { step(generator.next(value)); } catch (e) { reject(e); } }
        function rejected(value) { try { step(generator["throw"](value)); } catch (e) { reject(e); } }
        function step(result) { result.done ? resolve(result.value) : adopt(result.value).then(fulfilled, rejected); }
        step((generator = generator.apply(thisArg, _arguments || [])).next());
    });
};
var __asyncValues = (this && this.__asyncValues) || function (o) {
    if (!Symbol.asyncIterator) throw new TypeError("Symbol.asyncIterator is not defined.");
    var m = o[Symbol.asyncIterator], i;
    return m ? m.call(o) : (o = typeof __values === "function" ? __values(o) : o[Symbol.iterator](), i = {}, verb("next"), verb("throw"), verb("return"), i[Symbol.asyncIterator] = function () { return this; }, i);
    function verb(n) { i[n] = o[n] && function (v) { return new Promise(function (resolve, reject) { v = o[n](v), settle(resolve, reject, v.done, v.value); }); }; }
    function settle(resolve, reject, d, v) { Promise.resolve(v).then(function(v) { resolve({ value: v, done: d }); }, reject); }
};
import path from 'path';
import promises from 'fs/promises';
import { getPackageJSONInfo } from './PackageJSONInfo';
import { getDomainPattern, IP_Pattern, Network_Command_Pattern, SensitiveStringPattern, getDomainsType } from './Patterns';
import { getAllJSFilesInInstallScript } from './GetInstallScripts';
import { extractFeaturesFromJSFileByAST } from './AST';
import { matchUseRegExp } from './RegExp';
import { PositionRecorder } from './PositionRecorder';
import { setPositionRecorder } from '../config';
import { getPackageFromDir } from '../util';
import { Logger } from '../Logger';
import { readScriptAnalysisResult, extractPackageNameFromPath } from './ScriptAnalysisReader';
const ALLOWED_MAX_JS_SIZE = 2 * 1024 * 1024;
/**
 * Extract features from the npm package
 * @param packagePath the directory of the npm package, where there should be a package.json file
 * @param scriptAnalysisDir optional path to scriptAnalysis results directory
 * @param category optional category name (e.g., 'malicious' or 'benign'). If not provided, will be inferred from packagePath
 */
export function getPackageFeatureInfo(packagePath, scriptAnalysisDir, category) {
    return __awaiter(this, void 0, void 0, function* () {
        var _a;
        const positionRecorder = new PositionRecorder();
        const result = {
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
            includeSuspiciousObfuscate: false,
            includeSensitiveFiles: false,
            installCommand: [],
            executeJSFiles: [],
            // Script analysis features
            hasMaliciousScript: false,
            hasInstallScript: false,
            riskScore: 0,
        };
        try {
            // const packageJSONPath = path.join(packagePath, 'package', 'package.json')
            const actualPackagePath = yield getPackageFromDir(packagePath);
            if (actualPackagePath !== '') {
                const packageJSONPath = path.join(actualPackagePath, 'package.json');
                yield promises.access(packageJSONPath);
                const packageJSONInfo = yield getPackageJSONInfo(packageJSONPath);
                // Copy installCommand and executeJSFiles for internal use
                result.installCommand = packageJSONInfo.installCommand;
                result.executeJSFiles = packageJSONInfo.executeJSFiles;
                // analyze commands in the install script 
                for (const scriptContent of packageJSONInfo.installCommand) {
                    {
                        const matchResult = scriptContent.match(IP_Pattern);
                        if (matchResult != null) {
                            result.includeIP = true;
                            positionRecorder.addRecord('includeIP', { filePath: packageJSONPath, content: scriptContent });
                        }
                    }
                    {
                        const matchResult = scriptContent.match(getDomainPattern());
                        if (matchResult != null) {
                            const domainType = getDomainsType(matchResult);
                            if (result.includeDomain < domainType) {
                                result.includeDomain = domainType;
                            }
                            for (const domain of matchResult) {
                                positionRecorder.addRecord('includeDomain', {
                                    filePath: packageJSONPath,
                                    content: domain
                                });
                            }
                        }
                    }
                    {
                        const matchResult = scriptContent.match(Network_Command_Pattern);
                        if (matchResult != null) {
                            result.useNetwork = true;
                            positionRecorder.addRecord('useNetwork', {
                                filePath: packageJSONPath,
                                content: scriptContent
                            });
                        }
                    }
                    {
                        const matchResult = scriptContent.match(SensitiveStringPattern);
                        if (matchResult != null) {
                            result.includeSensitiveFiles = true;
                            positionRecorder.addRecord('includeSensitiveFiles', {
                                filePath: packageJSONPath,
                                content: scriptContent
                            });
                        }
                    }
                }
            }
        }
        catch (error) {
            Logger.error(`Cannot find package.json in ${packagePath}/package`);
        }
        // analyze JavaScript files in the install script
        yield getAllJSFilesInInstallScript(result.executeJSFiles);
        function traverseDir(dirPath) {
            return __awaiter(this, void 0, void 0, function* () {
                var _a, e_1, _b, _c;
                if (path.basename(dirPath) === 'node_modules') {
                    return;
                }
                const dir = yield promises.opendir(dirPath);
                try {
                    for (var _d = true, dir_1 = __asyncValues(dir), dir_1_1; dir_1_1 = yield dir_1.next(), _a = dir_1_1.done, !_a; _d = true) {
                        _c = dir_1_1.value;
                        _d = false;
                        const dirent = _c;
                        const jsFilePath = path.join(dirPath, dirent.name);
                        const isInstallScriptFile = result.executeJSFiles.findIndex(filePath => filePath === jsFilePath) >= 0;
                        if (dirent.isFile() && (dirent.name.endsWith('.js') || isInstallScriptFile)) {
                            yield new Promise((resolve) => {
                                setTimeout(() => __awaiter(this, void 0, void 0, function* () {
                                    const targetJSFilePath = path.join(dirPath, dirent.name);
                                    const jsFileContent = yield promises.readFile(targetJSFilePath, { encoding: 'utf-8' });
                                    const fileInfo = yield promises.stat(targetJSFilePath);
                                    if (fileInfo.size <= ALLOWED_MAX_JS_SIZE) {
                                        yield extractFeaturesFromJSFileByAST(jsFileContent, result, isInstallScriptFile, targetJSFilePath, positionRecorder);
                                        matchUseRegExp(jsFileContent, result, positionRecorder, targetJSFilePath);
                                    }
                                    resolve(true);
                                }), 0);
                            });
                        }
                        else if (dirent.isDirectory()) {
                            yield traverseDir(path.join(dirPath, dirent.name));
                        }
                    }
                }
                catch (e_1_1) { e_1 = { error: e_1_1 }; }
                finally {
                    try {
                        if (!_d && !_a && (_b = dir_1.return)) yield _b.call(dir_1);
                    }
                    finally { if (e_1) throw e_1.error; }
                }
            });
        }
        yield traverseDir(packagePath);
        // Load script analysis results if available
        if (scriptAnalysisDir) {
            try {
                const packageName = extractPackageNameFromPath(packagePath);
                Logger.info(`[PackageFeatureInfo] Loading scriptAnalysis for package: ${packageName}, scriptAnalysisDir: ${scriptAnalysisDir}`);
                // readScriptAnalysisResult 会自动检测 scriptAnalysisDir 是否已经是完整路径
                // 如果是完整路径（包含 JSON 文件），会直接使用；否则会使用 category 参数
                const scriptAnalysisResult = yield readScriptAnalysisResult(packageName, scriptAnalysisDir, category);
                if (scriptAnalysisResult) {
                    Logger.info(`[PackageFeatureInfo] Found scriptAnalysis result for ${packageName}: malicious=${scriptAnalysisResult.malicious}, has_install_script=${scriptAnalysisResult.has_install_script}, risk_score=${scriptAnalysisResult.risk_score}`);
                    // Map scriptAnalysis fields to PackageFeatureInfo
                    result.hasMaliciousScript = scriptAnalysisResult.malicious || false;
                    result.hasInstallScript = scriptAnalysisResult.has_install_script || false;
                    result.riskScore = scriptAnalysisResult.risk_score || 0;
                    // Record script analysis results
                    if (result.hasMaliciousScript) {
                        positionRecorder.addRecord('hasMaliciousScript', {
                            filePath: scriptAnalysisResult.package_json_path || '',
                            content: JSON.stringify({
                                malicious_type: scriptAnalysisResult.malicious_type,
                                risk_score: scriptAnalysisResult.risk_score,
                                suspicious_fields_count: ((_a = scriptAnalysisResult.suspicious_fields) === null || _a === void 0 ? void 0 : _a.length) || 0
                            })
                        });
                    }
                    if (result.hasInstallScript) {
                        positionRecorder.addRecord('hasInstallScript', {
                            filePath: scriptAnalysisResult.package_json_path || '',
                            content: JSON.stringify({
                                has_install_script: true,
                                risk_score: scriptAnalysisResult.risk_score
                            })
                        });
                    }
                }
            }
            catch (error) {
                Logger.error(`Failed to load script analysis results: ${error}`);
                // Continue without script analysis results
            }
        }
        setPositionRecorder(positionRecorder);
        return result;
    });
}
//# sourceMappingURL=PackageFeatureInfo.js.map