/* eslint-disable jsdoc/require-jsdoc, complexity, sonarjs/cognitive-complexity */
const { extractRelativePath } = require('../../../../../util/file-util')
const EntryPoint = require('../../../common/entrypoint/entrypoint')
const Constant = require('../../../../../util/constant')

const HTTP_METHODS = new Set(['get', 'post', 'put', 'patch', 'delete', 'head', 'options'])
const MAX_AST_TRAVERSAL_DEPTH = 64

interface ASTObject {
  type?: string
  body?: any
  [key: string]: any
}

interface FilenameAstMap {
  [filename: string]: ASTObject
}

interface FunctionRecord {
  node: any
  name: string
}

interface RouteRegistration {
  name: string
  view: boolean
}

interface AiohttpCollectCtx {
  filename: string
  filenameRoot: string
  shortFileName: string
  functionsByName: Map<string, FunctionRecord[]>
  classesByName: Map<string, any[]>
  registrations: RouteRegistration[]
  entryPointArray: any[]
  entryPointSourceArray: any[]
  viewRangeArray: any[]
  seenEntryPoints: Set<string>
  seenSources: Set<string>
}

function isAiohttpImport(node: any): boolean {
  if (!node || node.type !== 'ImportExpression') return false
  const candidates = [
    node.from?.value,
    node.module?.value,
    node.imported?.value,
    node.imported?.name,
    node.source?.value,
  ]
  return candidates.some((value) => typeof value === 'string' && (value === 'aiohttp' || value.startsWith('aiohttp.')))
}

function containsAiohttpImport(node: any, depth = 0): boolean {
  if (!node || depth > MAX_AST_TRAVERSAL_DEPTH || typeof node !== 'object') return false
  if (Array.isArray(node)) {
    return node.some((item) => containsAiohttpImport(item, depth + 1))
  }
  if (isAiohttpImport(node)) return true
  for (const [key, value] of Object.entries(node)) {
    if (key === 'parent' || key === 'loc' || key === '_meta') continue
    if (containsAiohttpImport(value, depth + 1)) return true
  }
  return false
}

function getTailName(node: any): string | undefined {
  if (!node) return undefined
  if (node.type === 'Identifier' && typeof node.name === 'string') return node.name
  if (node.type === 'MemberAccess' && typeof node.property?.name === 'string') return node.property.name
  return undefined
}

function getIdentifierName(node: any): string | undefined {
  return node?.type === 'Identifier' && typeof node.name === 'string' ? node.name : undefined
}

function getLiteralPath(node: any): string | undefined {
  if (node?.type !== 'Literal' || typeof node.value !== 'string') return undefined
  return node.value.startsWith('/') ? node.value : undefined
}

function getDecorators(node: any): any[] {
  if (Array.isArray(node?._meta?.decorators)) return node._meta.decorators
  return Array.isArray(node?.decorators) ? node.decorators : []
}

function isAiohttpRouteDecorator(decorator: any): boolean {
  if (decorator?.type !== 'CallExpression' || decorator.callee?.type !== 'MemberAccess') return false
  const methodName = getTailName(decorator.callee)
  if (!methodName || (methodName !== 'route' && !HTTP_METHODS.has(methodName))) return false
  return Boolean(getLiteralPath(decorator.arguments?.[0]))
}

function getFunctionName(node: any): string | undefined {
  return node?.id?.name || node?.name?.name || node?.name?.value
}

function getSourceLocationKey(filename: string, functionName: string, node: any): string {
  return [filename, functionName, node.loc?.start?.line ?? '', node.loc?.start?.column ?? ''].join(':')
}

function addEntryPoint(ctx: AiohttpCollectCtx, functionName: string, node: any, isViewMethod = false): void {
  const key = getSourceLocationKey(ctx.filename, functionName, node)
  if (ctx.seenEntryPoints.has(key)) return
  ctx.seenEntryPoints.add(key)

  const entryPoint = new EntryPoint(Constant.ENGIN_START_FUNCALL)
  entryPoint.filePath = ctx.shortFileName
  entryPoint.functionName = functionName
  entryPoint.attribute = 'HTTP'
  entryPoint.funcLocStart = node.loc?.start?.line
  entryPoint.funcLocEnd = node.loc?.end?.line
  ctx.entryPointArray.push(entryPoint)

  if (isViewMethod) {
    ctx.viewRangeArray.push({
      scopeFile: ctx.shortFileName,
      start: entryPoint.funcLocStart,
      end: entryPoint.funcLocEnd,
    })
    return
  }

  const requestParam = node.parameters?.[0]
  const requestName = requestParam?.id?.name || requestParam?.name?.name || requestParam?.name?.value
  if (!requestName) return
  const sourceKey = `${key}:${requestName}`
  if (ctx.seenSources.has(sourceKey)) return
  ctx.seenSources.add(sourceKey)
  ctx.entryPointSourceArray.push({
    introPoint: 4,
    kind: 'PYTHON_INPUT',
    path: requestName,
    scopeFunc: functionName,
    scopeFile: ctx.shortFileName,
    locStart: node.loc?.start?.line,
    locEnd: node.loc?.end?.line,
    locColumnStart: node.loc?.start?.column,
    locColumnEnd: node.loc?.end?.column,
  })
}

function registerDecoratedHandlers(node: any, ctx: AiohttpCollectCtx): void {
  const functionName = getFunctionName(node)
  if (!functionName || !getDecorators(node).some(isAiohttpRouteDecorator)) return
  addEntryPoint(ctx, functionName, node)
}

function registerCallRoute(node: any, ctx: AiohttpCollectCtx): void {
  if (node?.type !== 'CallExpression' || node.callee?.type !== 'MemberAccess') return
  const methodName = getTailName(node.callee)
  const args = Array.isArray(node.arguments) ? node.arguments : []
  if (!methodName) return

  let handlerName: string | undefined
  let isView = false
  if (methodName === 'add_route') {
    handlerName = getLiteralPath(args[1]) ? getIdentifierName(args[2]) : getIdentifierName(args[1])
  } else if (methodName === 'add_view' || methodName === 'view') {
    handlerName = getTailName(args[1])
    isView = true
  } else if (methodName.startsWith('add_') && HTTP_METHODS.has(methodName.slice(4))) {
    handlerName = getIdentifierName(args[1])
  } else if (HTTP_METHODS.has(methodName) && typeof getLiteralPath(args[0]) === 'string') {
    handlerName = getIdentifierName(args[1])
  }

  if (handlerName) ctx.registrations.push({ name: handlerName, view: isView })
}

function collectSymbolsAndRoutes(node: any, ctx: AiohttpCollectCtx, depth = 0): void {
  if (!node || typeof node !== 'object' || depth > MAX_AST_TRAVERSAL_DEPTH) return
  if (Array.isArray(node)) {
    for (const item of node) collectSymbolsAndRoutes(item, ctx, depth + 1)
    return
  }
  if (node.type === 'FunctionDefinition') {
    const functionName = getFunctionName(node)
    if (functionName) {
      const records = ctx.functionsByName.get(functionName) || []
      records.push({ node, name: functionName })
      ctx.functionsByName.set(functionName, records)
    }
    registerDecoratedHandlers(node, ctx)
  } else if (node.type === 'ClassDefinition') {
    const className = getFunctionName(node)
    if (className) {
      const classes = ctx.classesByName.get(className) || []
      classes.push(node)
      ctx.classesByName.set(className, classes)
    }
  } else if (node.type === 'CallExpression') {
    registerCallRoute(node, ctx)
  }

  for (const [key, value] of Object.entries(node)) {
    if (key === 'parent' || key === 'loc' || key === '_meta') continue
    collectSymbolsAndRoutes(value, ctx, depth + 1)
  }
}

function registerReferencedHandlers(ctx: AiohttpCollectCtx): void {
  for (const registration of ctx.registrations) {
    if (registration.view) {
      const classes = ctx.classesByName.get(registration.name) || []
      for (const classNode of classes) {
        for (const member of Array.isArray(classNode.body) ? classNode.body : []) {
          const methodName = member?.type === 'FunctionDefinition' ? getFunctionName(member) : undefined
          if (methodName && HTTP_METHODS.has(methodName)) {
            addEntryPoint(ctx, methodName, member, true)
          }
        }
      }
      continue
    }
    const functions = ctx.functionsByName.get(registration.name) || []
    for (const fn of functions) {
      addEntryPoint(ctx, fn.name, fn.node)
    }
  }
}

function findAiohttpEntryPointAndSource(filenameAstObj: FilenameAstMap, dir: string) {
  const aiohttpEntryPointArray: any[] = []
  const aiohttpEntryPointSourceArray: any[] = []
  const aiohttpViewMethodRangeArray: any[] = []

  for (const filename in filenameAstObj) {
    const ast = filenameAstObj[filename]
    if (!containsAiohttpImport(ast)) continue
    const ctx: AiohttpCollectCtx = {
      filename,
      filenameRoot: dir,
      shortFileName: extractRelativePath(filename, dir),
      functionsByName: new Map<string, FunctionRecord[]>(),
      classesByName: new Map<string, any[]>(),
      registrations: [],
      entryPointArray: aiohttpEntryPointArray,
      entryPointSourceArray: aiohttpEntryPointSourceArray,
      viewRangeArray: aiohttpViewMethodRangeArray,
      seenEntryPoints: new Set<string>(),
      seenSources: new Set<string>(),
    }
    collectSymbolsAndRoutes(ast, ctx)
    registerReferencedHandlers(ctx)
  }

  return {
    aiohttpEntryPointArray,
    aiohttpEntryPointSourceArray,
    aiohttpViewMethodRangeArray,
  }
}

function isAiohttpViewRequestAccess(node: any): boolean {
  return (
    node?.type === 'MemberAccess' &&
    node.object?.type === 'Identifier' &&
    node.object.name === 'self' &&
    node.property?.type === 'Identifier' &&
    node.property.name === 'request'
  )
}

export { findAiohttpEntryPointAndSource, isAiohttpViewRequestAccess }
