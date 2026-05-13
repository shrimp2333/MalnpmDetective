import path from 'path'
import promises from 'fs/promises'

/**
 * 与 robust-pypi-detector `feature_extractor.py` 中 `GetNumFilesType.file_ext` 顺序与集合完全一致。
 * 每维为包目录下（递归，排除 node_modules）匹配该后缀的文件个数。
 */
export const FILE_EXT_ROBUST_PYPI = [
  'bat', 'bz2', 'c', 'cert', 'conf', 'cpp', 'crt', 'css', 'csv', 'deb', 'erb', 'gemspec', 'gif', 'gz', 'h', 'html', 'ico', 'ini', 'jar', 'java', 'jpg', 'js', 'json',
  'key', 'm4v', 'markdown', 'md', 'pdf', 'pem', 'png', 'ps', 'py', 'rb', 'rpm', 'rst', 'sh', 'svg', 'toml', 'ttf', 'txt', 'xml', 'yaml', 'yml', 'eot', 'exe', 'jpeg',
  'properties', 'sql', 'swf', 'tar', 'woff', 'woff2', 'aac', 'bmp', 'cfg', 'dcm', 'dll', 'doc', 'flac', 'flv', 'ipynb', 'm4a', 'mid', 'mkv', 'mp3', 'mp4', 'mpg',
  'ogg', 'otf', 'pickle', 'pkl', 'psd', 'pxd', 'pxi', 'pyc', 'pyx', 'r', 'rtf', 'so', 'sqlite', 'tif', 'tp', 'wav', 'webp', 'whl', 'xcf', 'xz', 'zip', 'mov', 'wasm', 'webm'
] as const

const EXT_INDEX = new Map<string, number>(
  FILE_EXT_ROBUST_PYPI.map((e, i) => [e, i])
)

/**
 * 统计与 PyPI 检测器 `Path(base_path).rglob('*.ext')` 等价的各后缀文件数量向量（长度 91）。
 */
export async function countRobustPypiStyleExtensions (packageRoot: string): Promise<number[]> {
  const counts: number[] = new Array(FILE_EXT_ROBUST_PYPI.length).fill(0) as number[]

  async function walk (dirPath: string): Promise<void> {
    if (path.basename(dirPath) === 'node_modules') {
      return
    }
    let dir
    try {
      dir = await promises.opendir(dirPath)
    } catch {
      return
    }
    for await (const dirent of dir) {
      const full = path.join(dirPath, dirent.name)
      if (dirent.isDirectory()) {
        await walk(full)
      } else if (dirent.isFile()) {
        const raw = path.extname(dirent.name)
        const ext = raw.startsWith('.') ? raw.slice(1).toLowerCase() : ''
        if (ext === '') continue
        const idx = EXT_INDEX.get(ext)
        if (idx !== undefined) {
          counts[idx]++
        }
      }
    }
  }

  await walk(packageRoot)
  return counts
}
