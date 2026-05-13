const MAX_RECORD_NUMBER = 1000;
export class PositionRecorder {
    constructor() {
        this.featurePosSet = {
            includeIP: [],
            useBase64Conversion: [],
            includeDomain: [],
            includeByteString: [],
            useBuffer: [],
            useEval: [],
            useProcess: [],
            useFileSystem: [],
            useNetwork: [],
            useProcessEnv: [],
            useEncryptAndEncode: [],
            useOperatingSystem: [],
            includeSuspiciousObfuscate: [],
            includeSensitiveFiles: [],
            hasMaliciousScript: [],
            hasInstallScript: []
        };
    }
    addRecord(key, record) {
        if (this.featurePosSet[key].length > MAX_RECORD_NUMBER) {
            return;
        }
        this.featurePosSet[key].push(record);
    }
    serializeRecord() {
        return JSON.stringify(this.featurePosSet);
    }
}
//# sourceMappingURL=PositionRecorder.js.map