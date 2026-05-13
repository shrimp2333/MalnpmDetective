import { type PackageFeatureInfo } from './PackageFeatureInfo'

const MAX_RECORD_NUMBER = 1000

export interface Record {
  filePath: string
  content: {
    start: {
      line: number
      column: number
    }
    end: {
      line: number
      column: number
    }
  } | string
}

type RecordFeatureInfo = Omit<PackageFeatureInfo, 'includeBase64String' | 'installCommand' | 'executeJSFiles' | 'packageName' | 'version' | 'packageJSONRiskScore' | 'fileExtCounts'>

export class PositionRecorder {
  featurePosSet: { [k in keyof RecordFeatureInfo]: Record[] } = {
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
    hasSyntaxError: [],
    // 11 维混淆特征向量
    obfStringArray: [],
    obfPacker: [],
    obfArrayJoin: [],
    obfCommentChar: [],
    obfBase64Tamper: [],
    obfDynamicMethod: [],
    obfBase64Exec: [],
    obfHexModule: [],
    obfHexExec: [],
    obfHexBuffer: [],
    obfJsShell: [],
    includeSensitiveFiles: [],
    hasMaliciousScript: [],
    hasInstallScript: [],
    potentialTyposquattingPacName: [],
    countChildProcessSpawn: [],
    countChildProcessExec: [],
    countChildProcessFork: [],
    countChildProcessOther: [],
    countFsRead: [],
    countFsWrite: [],
    countFsMeta: [],
    countFsDanger: [],
    countNetHttpHttps: [],
    countNetFetch: [],
    countNetDns: [],
    countNetSocket: [],
    countBufferFrom: [],
    countBase64AtobBtoa: [],
    countCryptoHash: [],
    countStringEncoding: [],
    countEvalLike: [],
    countDynamicImport: [],
    countRequireNonLiteral: [],
    countUrlLikeStrings: [],
    countIpLikeStrings: []
  }

  addRecord (key: keyof PackageFeatureInfo, record: Record) {
    if (this.featurePosSet[key].length > MAX_RECORD_NUMBER) {
      return
    }
    this.featurePosSet[key].push(record)
  }

  serializeRecord () {
    return JSON.stringify(this.featurePosSet)
  }
}
