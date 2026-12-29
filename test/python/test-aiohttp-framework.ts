import * as assert from 'assert'
import * as path from 'path'
import { describe, it } from 'mocha'

const {
  findAiohttpEntryPointAndSource,
  isAiohttpViewRequestAccess,
} = require('../../src/engine/analyzer/python/aiohttp/entrypoint-collector/aiohttp-entrypoint')
const AiohttpTaintChecker = require('../../src/checker/taint/python/aiohttp-taint-checker')
const BasicRuleHandler = require('../../src/checker/common/rules-basic-handler')
const Config = require('../../src/config')

type ASTNode = Record<string, any>

function identifier(name: string): ASTNode {
  return { type: 'Identifier', name }
}

function member(object: ASTNode, propertyName: string): ASTNode {
  return { type: 'MemberAccess', object, property: identifier(propertyName) }
}

function literal(value: string): ASTNode {
  return { type: 'Literal', value }
}

function call(callee: ASTNode, ...args: ASTNode[]): ASTNode {
  return { type: 'CallExpression', callee, arguments: args }
}

function aiohttpImport(): ASTNode {
  return {
    type: 'ImportExpression',
    from: { value: 'aiohttp' },
    imported: identifier('web'),
  }
}

function functionNode(
  name: string,
  line: number,
  parameterNames: string[] = ['request'],
  decorators: ASTNode[] = []
): ASTNode {
  return {
    type: 'FunctionDefinition',
    id: identifier(name),
    parameters: parameterNames.map((parameterName) => ({
      type: 'VariableDeclaration',
      id: identifier(parameterName),
    })),
    body: [],
    _meta: { decorators },
    loc: {
      sourcefile: '/repo/app.py',
      start: { line, column: 0 },
      end: { line: line + 3, column: 0 },
    },
  }
}

function root(body: ASTNode[]): ASTNode {
  return { type: 'CompileUnit', body }
}

describe('aiohttp framework support', () => {
  const sourceRoot = path.resolve('/repo')
  const sourceFile = path.join(sourceRoot, 'app.py')

  it('collects RouteTableDef decorated handlers and only their request parameter as a source', () => {
    const routeDecorator = call(member(identifier('routes'), 'get'), literal('/items/{item_id}'))
    const handler = functionNode('get_item', 8, ['request', 'extra'], [routeDecorator])
    const result = findAiohttpEntryPointAndSource({ [sourceFile]: root([aiohttpImport(), handler]) }, sourceRoot)

    assert.strictEqual(result.aiohttpEntryPointArray.length, 1)
    assert.strictEqual(result.aiohttpEntryPointArray[0].functionName, 'get_item')
    assert.strictEqual(result.aiohttpEntryPointArray[0].attribute, 'HTTP')
    assert.ok(result.aiohttpEntryPointArray[0].filePath.endsWith('app.py'))
    assert.strictEqual(result.aiohttpEntryPointSourceArray.length, 1)
    assert.strictEqual(result.aiohttpEntryPointSourceArray[0].path, 'request')
    assert.strictEqual(result.aiohttpEntryPointSourceArray[0].kind, 'PYTHON_INPUT')
  })

  it('collects handlers registered through add_get, web.get and add_route without duplicates', () => {
    const handler = functionNode('fetch', 18)
    const body = [
      aiohttpImport(),
      handler,
      call(member(member(identifier('app'), 'router'), 'add_get'), literal('/fetch'), identifier('fetch')),
      call(member(identifier('web'), 'get'), literal('/fetch'), identifier('fetch')),
      call(
        member(member(identifier('app'), 'router'), 'add_route'),
        literal('POST'),
        literal('/fetch'),
        identifier('fetch')
      ),
    ]
    const result = findAiohttpEntryPointAndSource({ [sourceFile]: root(body) }, sourceRoot)

    assert.strictEqual(result.aiohttpEntryPointArray.length, 1)
    assert.strictEqual(result.aiohttpEntryPointSourceArray.length, 1)
    assert.strictEqual(result.aiohttpEntryPointArray[0].functionName, 'fetch')
  })

  it('collects resource.add_route handlers and ignores bound-method arguments', () => {
    const resourceHandler = functionNode('resource_handler', 24)
    const unrelatedHandler = functionNode('fetch', 28)
    const body = [
      aiohttpImport(),
      resourceHandler,
      unrelatedHandler,
      call(member(identifier('resource'), 'add_route'), literal('GET'), identifier('resource_handler')),
      call(member(identifier('web'), 'get'), literal('/bound'), member(identifier('controller'), 'fetch')),
    ]
    const result = findAiohttpEntryPointAndSource({ [sourceFile]: root(body) }, sourceRoot)

    assert.deepStrictEqual(
      result.aiohttpEntryPointArray.map((entryPoint: any) => entryPoint.functionName),
      ['resource_handler']
    )
  })

  it('collects registered web.View HTTP methods without marking self as a tainted parameter', () => {
    const viewClass = {
      type: 'ClassDefinition',
      id: identifier('ItemView'),
      body: [functionNode('get', 30, ['self']), functionNode('post', 36, ['self'])],
    }
    const body = [
      aiohttpImport(),
      viewClass,
      call(member(member(identifier('app'), 'router'), 'add_view'), literal('/items'), identifier('ItemView')),
    ]
    const result = findAiohttpEntryPointAndSource({ [sourceFile]: root(body) }, sourceRoot)

    assert.deepStrictEqual(
      result.aiohttpEntryPointArray.map((entryPoint: any) => entryPoint.functionName),
      ['get', 'post']
    )
    assert.strictEqual(result.aiohttpEntryPointSourceArray.length, 0)
    assert.strictEqual(result.aiohttpViewMethodRangeArray.length, 2)
  })

  it('does not infer aiohttp handlers in files without an aiohttp import', () => {
    const unrelatedDecorator = call(member(identifier('routes'), 'get'), literal('/items'))
    const handler = functionNode('get_item', 8, ['request'], [unrelatedDecorator])
    const result = findAiohttpEntryPointAndSource({ [sourceFile]: root([handler]) }, sourceRoot)

    assert.strictEqual(result.aiohttpEntryPointArray.length, 0)
    assert.strictEqual(result.aiohttpEntryPointSourceArray.length, 0)
  })

  it('registers collectors through the dedicated checker and exposes the bundled RuleConfig', () => {
    const routeDecorator = call(member(identifier('routes'), 'post'), literal('/submit'))
    const handler = functionNode('submit', 50, ['request'], [routeDecorator])
    const ast = root([aiohttpImport(), handler])
    ast._meta = { nodehash: 'aiohttp-test' }
    const analyzer = {
      entryPoints: [] as any[],
      topScope: {
        context: {
          files: {
            [sourceFile]: { astNode: ast },
          },
        },
      },
    }
    const previousMainDir = Config.maindir
    Config.maindir = sourceRoot
    try {
      const checker = new AiohttpTaintChecker({})
      checker.triggerAtStartOfAnalyze(analyzer)
      assert.strictEqual(analyzer.entryPoints.length, 1)
      assert.strictEqual(analyzer.entryPoints[0].functionName, 'submit')
      assert.strictEqual(checker.sourceScope.value.length, 1)
      assert.strictEqual(checker.sourceScope.value[0].path, 'request')
    } finally {
      Config.maindir = previousMainDir
    }
  })

  it('recognizes only the self.request member access used by aiohttp ClassBasedViews', () => {
    assert.strictEqual(isAiohttpViewRequestAccess(member(identifier('self'), 'request')), true)
    assert.strictEqual(isAiohttpViewRequestAccess(member(identifier('self'), 'response')), false)
    assert.strictEqual(isAiohttpViewRequestAccess(member(identifier('request'), 'body')), false)
  })

  it('marks self.request only when it is inside a registered aiohttp View method', () => {
    const viewClass = {
      type: 'ClassDefinition',
      id: identifier('ItemView'),
      body: [functionNode('get', 60, ['self'])],
    }
    const body = [
      aiohttpImport(),
      viewClass,
      call(member(member(identifier('app'), 'router'), 'add_view'), literal('/items'), identifier('ItemView')),
    ]
    const collected = findAiohttpEntryPointAndSource({ [sourceFile]: root(body) }, sourceRoot)
    const checker = new AiohttpTaintChecker({})
    checker.viewRequestSourceRanges = collected.aiohttpViewMethodRangeArray

    const access = member(identifier('self'), 'request')
    access.loc = {
      sourcefile: sourceFile,
      start: { line: 62, column: 4 },
      end: { line: 62, column: 16 },
    }
    const tags: string[] = []
    let traces: any[] = []
    const res = {
      taint: {
        addTag(tag: string) {
          tags.push(tag)
        },
        addSanitizerTag() {},
        getFirstTrace() {
          return traces[0]
        },
        clearTrace() {
          traces = []
        },
        hasTraces() {
          return traces.length > 0
        },
        setAllTraces(value: any[]) {
          traces = value
        },
      },
    }

    const previousMainDir = Config.maindir
    const previousReady = BasicRuleHandler.getPreprocessReady()
    Config.maindir = sourceRoot
    BasicRuleHandler.setPreprocessReady(true)
    try {
      checker.triggerAtMemberAccess({}, {}, access, {}, { res })
      assert.deepStrictEqual(tags, ['PYTHON_INPUT'])
      assert.strictEqual(traces.length, 1)
    } finally {
      Config.maindir = previousMainDir
      BasicRuleHandler.setPreprocessReady(previousReady)
    }
  })
})
