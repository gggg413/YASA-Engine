/* eslint-disable jsdoc/require-jsdoc */
const { PythonTaintAbstractChecker } = require('./python-taint-abstract-checker')
const Config = require('../../../config')
const { markTaintSource } = require('../common-kit/source-util')
const { extractRelativePath } = require('../../../util/file-util')
const {
  findAiohttpEntryPointAndSource,
  isAiohttpViewRequestAccess,
} = require('../../../engine/analyzer/python/aiohttp/entrypoint-collector/aiohttp-entrypoint')

interface SourceRange {
  scopeFile: string
  start: number
  end: number
}

class AiohttpTaintChecker extends PythonTaintAbstractChecker {
  viewRequestSourceRanges: SourceRange[]

  constructor(resultManager: any) {
    super(resultManager, 'taint_flow_python_aiohttp_input')
    this.viewRequestSourceRanges = []
  }

  triggerAtStartOfAnalyze(analyzer: any): void {
    const fileManager = analyzer?.topScope?.context?.files || {}
    const filenameAstObj: Record<string, any> = {}
    for (const filename in fileManager) {
      const ast = fileManager[filename]?.astNode
      if (ast?._meta?.nodehash !== undefined) filenameAstObj[filename] = ast
    }

    const { aiohttpEntryPointArray, aiohttpEntryPointSourceArray, aiohttpViewMethodRangeArray } =
      findAiohttpEntryPointAndSource(filenameAstObj, Config.maindir)

    analyzer.entryPoints.push(...aiohttpEntryPointArray)
    this.sourceScope.value.push(...aiohttpEntryPointSourceArray)
    this.viewRequestSourceRanges = aiohttpViewMethodRangeArray
    this.addSourceTagForSourceScope('PYTHON_INPUT', this.sourceScope.value)
    this.addSourceTagForcheckerRuleConfigContent('PYTHON_INPUT', this.checkerRuleConfigContent)
  }

  triggerAtMemberAccess(analyzer: any, scope: any, node: any, state: any, info: any): void {
    if (!isAiohttpViewRequestAccess(node) || !info?.res) return
    const sourceFile = extractRelativePath(node.loc?.sourcefile || '', Config.maindir)
    const line = node.loc?.start?.line
    if (!line) return
    const inRegisteredViewMethod = this.viewRequestSourceRanges.some(
      (range) => sourceFile === range.scopeFile && line >= range.start && line <= range.end
    )
    if (inRegisteredViewMethod) {
      markTaintSource(info.res, { path: node, kind: 'PYTHON_INPUT' })
    }
  }
}

module.exports = AiohttpTaintChecker
