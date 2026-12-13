import {TalentEngine, TalentResult, ToolDefinition} from './types';

// Restricted numeric grammar: no dynamic code, properties or variables.
function evaluateMath(input: string): number {
  if (input.length > 2048) throw new Error('Expression too long');
  const tokens =
    input.match(
      /(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][+-]?\d+)?|[a-zA-Z][a-zA-Z0-9]*|[^\s]/g,
    ) || [];
  if (tokens.length > 512) throw new Error('Expression too complex');
  let i = 0;
  const functions = new Map<string, (x: number) => number>([
    ['sqrt', Math.sqrt],
    ['sin', Math.sin],
    ['cos', Math.cos],
    ['tan', Math.tan],
    ['asin', Math.asin],
    ['acos', Math.acos],
    ['atan', Math.atan],
    ['log', Math.log],
    ['ln', Math.log],
    ['log10', Math.log10],
    ['exp', Math.exp],
    ['abs', Math.abs],
    ['floor', Math.floor],
    ['ceil', Math.ceil],
    ['round', Math.round],
  ]);
  function parse(min: number, depth: number): number {
    if (depth > 64) throw new Error('Expression too deeply nested');
    const t = tokens[i++];
    let value: number;
    if (t === '+' || t === '-') {
      value = parse(3, depth + 1) * (t === '-' ? -1 : 1);
    } else if (t === '(') {
      value = parse(0, depth + 1);
      if (tokens[i++] !== ')') throw new Error('Expected closing parenthesis');
    } else if (t && /^(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][+-]?\d+)?$/.test(t)) {
      value = Number(t);
    } else if (t && /^(pi|e)$/i.test(t)) {
      value = t.toLowerCase() === 'pi' ? Math.PI : Math.E;
    } else if (t && functions.has(t)) {
      if (tokens[i++] !== '(') throw new Error('Expected opening parenthesis');
      value = functions.get(t)!(parse(0, depth + 1));
      if (tokens[i++] !== ')') throw new Error('Expected closing parenthesis');
    } else {
      throw new Error('Unsupported mathematical expression');
    }
    while (i < tokens.length) {
      const op = tokens[i];
      const p =
        op === '+' || op === '-'
          ? 1
          : op === '*' || op === '/' || op === '%'
            ? 2
            : op === '^'
              ? 4
              : -1;
      if (p < min) break;
      i++;
      const rhs = parse(op === '^' ? p : p + 1, depth + 1);
      switch (op) {
        case '+':
          value += rhs;
          break;
        case '-':
          value -= rhs;
          break;
        case '*':
          value *= rhs;
          break;
        case '/':
          value /= rhs;
          break;
        case '%':
          value %= rhs;
          break;
        case '^':
          value = Math.pow(value, rhs);
          break;
      }
    }
    return value;
  }
  const result = parse(0, 0);
  if (i !== tokens.length) throw new Error('Unexpected token');
  return result;
}

export class CalculateEngine implements TalentEngine {
  readonly name = 'calculate';

  async execute(args: Record<string, any>): Promise<TalentResult> {
    const expression =
      typeof args.expression === 'string' ? args.expression : '';
    if (!expression) {
      return {
        type: 'error',
        summary: 'calculate: missing or empty "expression" argument',
        errorMessage:
          'expression argument is required and must be a non-empty string',
      };
    }

    try {
      const result = evaluateMath(expression);
      const precision =
        typeof args.precision === 'number' ? args.precision : 10;
      const formatted =
        typeof result === 'number'
          ? parseFloat(result.toPrecision(precision)).toString()
          : String(result);
      return {
        type: 'text',
        summary: `${expression} = ${formatted}`,
      };
    } catch (e) {
      const errMsg = e instanceof Error ? e.message : String(e);
      return {
        type: 'error',
        summary: `calculate: failed to evaluate "${expression}"`,
        errorMessage: errMsg,
      };
    }
  }

  toToolDefinition(): ToolDefinition {
    return {
      type: 'function',
      function: {
        name: 'calculate',
        description:
          'Evaluate a mathematical expression and return the result.',
        parameters: {
          type: 'object',
          properties: {
            expression: {
              type: 'string',
              description:
                'Mathematical expression to evaluate (e.g., "2^10", "sqrt(144)", "sin(pi/2)").',
            },
            precision: {
              type: 'number',
              description: 'Number of significant digits (default: 10).',
            },
          },
          required: ['expression'],
        },
      },
    };
  }
}
