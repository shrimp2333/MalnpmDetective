import chalk from 'chalk'

/** 设为 1/true 时可恢复 ScriptAnalysisReader、批量扫描等非包级细节的日志（Logger.debug）。 */
function isVerbose (): boolean {
  const v = process.env.FEATURE_EXTRACT_VERBOSE
  return v === '1' || v?.toLowerCase() === 'true'
}

export const Logger = {
  info (message: string) {
    console.log(chalk.green(`${new Date().toLocaleString()}: ${message}\n`))
  },
  /** 仅 FEATURE_EXTRACT_VERBOSE 时打印，默认静默。 */
  debug (message: string) {
    if (!isVerbose()) return
    console.log(chalk.gray(`${new Date().toLocaleString()}: ${message}\n`))
  },
  warning (message: string) {
    console.log(chalk.yellow(`${new Date().toLocaleString()}: ${message}\n`))
  },
  error (message: string) {
    console.log(chalk.red(`${new Date().toLocaleString()}: ${message}\n`))
  }
}
