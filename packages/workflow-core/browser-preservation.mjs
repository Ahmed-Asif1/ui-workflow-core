// Structured requirements are data. Free-form behavior still needs a human check.
export const preservationSyntax =
  'Use selector: #details for presence, keyboard: #menu-button for Tab reachability, anchor: #details for Enter hash navigation, click: #open-modal -> #modal for click interactions, hover: #trigger -> #tooltip for hover states, type: #search = "query" -> .result for input flows, or text: h1 *= "Welcome" for copy checks. Other text needs manual review.';

function parseInteractionDirective(requirement) {
  const clickMatch = /^click:\s*(.+?)(?:\s*->\s*(.+))?$/i.exec(requirement);
  if (clickMatch) {
    return {
      kind: 'click',
      target: clickMatch[1].trim(),
      expectSelector: clickMatch[2]?.trim() || null,
    };
  }
  const hoverMatch = /^hover:\s*(.+?)(?:\s*->\s*(.+))?$/i.exec(requirement);
  if (hoverMatch) {
    return {
      kind: 'hover',
      target: hoverMatch[1].trim(),
      expectSelector: hoverMatch[2]?.trim() || null,
    };
  }
  const typeMatch =
    /^type:\s*(.+?)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s->]+))(?:\s*->\s*(.+))?$/i.exec(requirement);
  if (typeMatch) {
    return {
      kind: 'type',
      target: typeMatch[1].trim(),
      inputValue: typeMatch[2] ?? typeMatch[3] ?? typeMatch[4] ?? '',
      expectSelector: typeMatch[5]?.trim() || null,
    };
  }
  const textMatch = /^text:\s*(.+?)\s*\*=\s*(?:"([^"]+)"|'([^']+)'|(.+))$/i.exec(requirement);
  if (textMatch) {
    return {
      kind: 'text',
      target: textMatch[1].trim(),
      expectedText: (textMatch[2] ?? textMatch[3] ?? textMatch[4] ?? '').trim(),
    };
  }
  return null;
}

async function isValidCssSelector(page, selector) {
  if (!selector) return false;
  return await page.evaluate((value) => {
    try {
      document.querySelector(value);
      return true;
    } catch {
      return false;
    }
  }, selector);
}

export async function checkPreservedBehaviors(page, requirements, inspectSelectors, signal) {
  const result = await page.evaluate(inspectSelectors, requirements);
  const keyboard = [];
  const anchors = [];
  const interactive = [];
  const interactionSteps = [];

  for (const check of result.checks) {
    if (check.selectorCheck) {
      interactionSteps.push({
        requirement: check.requirement,
        kind: 'selector',
        target: check.requirement.replace(/^selector:\s*/i, '').trim(),
        status: check.matched ? 'passed' : 'failed',
        matched: check.matched,
        durationMs: 0,
      });
      continue;
    }
    const kbAnchorMatch = /^(keyboard|anchor):\s*(.*)$/i.exec(check.requirement);
    if (kbAnchorMatch) {
      const [, action, target] = kbAnchorMatch;
      check.selectorCheck = false;
      if (action.toLowerCase() === 'anchor') {
        if (/^#[a-z][\w:.-]*$/i.test(target)) anchors.push({ check, target });
        else check.status = 'invalid';
      } else if (await isValidCssSelector(page, target)) {
        keyboard.push({ check, target });
      } else {
        check.status = 'invalid';
      }
      continue;
    }
    const directive = parseInteractionDirective(check.requirement);
    if (directive) {
      check.selectorCheck = false;
      const targetOk = await isValidCssSelector(page, directive.target);
      const expectOk =
        !directive.expectSelector || (await isValidCssSelector(page, directive.expectSelector));
      if (!targetOk || !expectOk || (directive.kind === 'text' && !directive.expectedText)) {
        check.status = 'invalid';
      } else {
        interactive.push({ check, directive });
      }
    }
  }

  const kbStart = Date.now();
  for (let step = 0; step < 40 && keyboard.some(({ check }) => !check.matched); step++) {
    signal?.throwIfAborted();
    await page.keyboard.press('Tab');
    const reached = await page.evaluate(
      (targets) => targets.map((target) => document.activeElement?.matches(target) ?? false),
      keyboard.map(({ target }) => target),
    );
    keyboard.forEach(({ check }, index) => {
      check.matched ||= reached[index];
    });
  }
  const kbDuration = Date.now() - kbStart;
  for (const { check, target } of keyboard) {
    check.status = check.matched ? 'matched' : 'failed';
    if (!check.matched) check.reason = 'Target did not receive focus within 40 Tab presses.';
    interactionSteps.push({
      requirement: check.requirement,
      kind: 'keyboard',
      target,
      status: check.matched ? 'passed' : 'failed',
      matched: check.matched,
      durationMs: kbDuration,
      ...(check.reason ? { reason: check.reason } : {}),
    });
  }

  for (const { check, target } of anchors) {
    signal?.throwIfAborted();
    const stepStart = Date.now();
    const link = page.locator(`a[href=${JSON.stringify(target)}]:visible`).first();
    const destination = page.locator(`[id=${JSON.stringify(target.slice(1))}]`).first();
    try {
      if (!(await link.count()) || !(await destination.isVisible())) {
        throw Error('Missing visible link or destination');
      }
      await page.evaluate(() =>
        history.replaceState(history.state, '', location.pathname + location.search),
      );
      await link.press('Enter', { timeout: 700 });
      await page.waitForFunction((hash) => location.hash === hash, target, { timeout: 700 });
      check.matched = await destination.isVisible();
    } catch {
      check.matched = false;
    }
    check.status = check.matched ? 'matched' : 'failed';
    if (!check.matched) check.reason = 'Enter did not navigate to a visible same-page destination.';
    interactionSteps.push({
      requirement: check.requirement,
      kind: 'anchor',
      target,
      status: check.matched ? 'passed' : 'failed',
      matched: check.matched,
      durationMs: Date.now() - stepStart,
      ...(check.reason ? { reason: check.reason } : {}),
    });
  }

  for (const { check, directive } of interactive) {
    signal?.throwIfAborted();
    const stepStart = Date.now();
    try {
      const loc = page.locator(directive.target).first();
      if (!(await loc.count()) || !(await loc.isVisible())) {
        throw new Error(`Target "${directive.target}" is missing or hidden.`);
      }
      if (directive.kind === 'click') {
        await loc.click({ timeout: 900 });
      } else if (directive.kind === 'hover') {
        await loc.hover({ timeout: 900 });
      } else if (directive.kind === 'type') {
        await loc.fill(directive.inputValue ?? '', { timeout: 900 });
      } else if (directive.kind === 'text') {
        const actual = ((await loc.innerText({ timeout: 700 })) || '').toLowerCase();
        if (!actual.includes(directive.expectedText.toLowerCase())) {
          throw new Error(
            `Expected "${directive.target}" to include "${directive.expectedText}".`,
          );
        }
      }
      if (directive.expectSelector) {
        const expectedLoc = page.locator(directive.expectSelector).first();
        await expectedLoc.waitFor({ state: 'visible', timeout: 900 });
      }
      check.matched = true;
    } catch (err) {
      check.matched = false;
      check.reason = err?.message
        ? String(err.message).split('\n')[0].slice(0, 180)
        : `Interaction ${directive.kind} failed.`;
    }
    check.status = check.matched ? 'matched' : 'failed';
    interactionSteps.push({
      requirement: check.requirement,
      kind: directive.kind,
      target: directive.target,
      ...(directive.expectSelector ? { expectSelector: directive.expectSelector } : {}),
      ...(directive.expectedText ? { expectedText: directive.expectedText } : {}),
      status: check.matched ? 'passed' : 'failed',
      matched: check.matched,
      durationMs: Date.now() - stepStart,
      ...(check.reason ? { reason: check.reason } : {}),
    });
  }

  const behaviors = [...keyboard, ...anchors, ...interactive].map(({ check }) => check);
  result.checkedCount += behaviors.length;
  result.matchedCount += behaviors.filter((check) => check.matched).length;
  result.failedBehaviors = behaviors
    .filter((check) => !check.matched)
    .map((check) => check.requirement);
  result.invalidSelectors = result.checks
    .filter(({ status }) => status === 'invalid')
    .map(({ requirement }) => requirement);
  result.manualReview = result.checks
    .filter(({ status }) => status === 'manual')
    .map(({ requirement }) => requirement);
  result.warnings = [...result.manualReview, ...result.invalidSelectors];
  result.interactionSteps = interactionSteps;
  result.passed = !result.failedSelectors.length && !result.failedBehaviors.length;
  result.status = !result.passed ? 'failed' : result.warnings.length ? 'manual-required' : 'passed';
  return result;
}

// Sample the browser animation timeline across frames in the requested media mode.
export function observePageMotion() {
  return new Promise((resolve) => {
    const sampled = new Map();
    const start = performance.now();
    const frame = () => {
      for (const animation of document.getAnimations().slice(0, 80)) {
        if (animation.playState !== 'running' || typeof animation.currentTime !== 'number')
          continue;
        if (!sampled.has(animation) && sampled.size < 80) {
          sampled.set(animation, { time: animation.currentTime, progressed: false });
        }
        const sample = sampled.get(animation);
        if (sample && Math.abs(sample.time - animation.currentTime) >= 1) sample.progressed = true;
      }
      if (performance.now() - start < 180) requestAnimationFrame(frame);
      else
        resolve({
          observed: sampled.size,
          progressed: [...sampled.values()].filter((a) => a.progressed).length,
        });
    };
    requestAnimationFrame(frame);
  });
}

export function checkExplicitStyleConstraints(brief) {
  return {
    solidFills: /\b(?:no|without|avoid)\s+(?:css\s+)?gradients?\b/i.test(brief),
    heavyHeading:
      /\b(?:headings?|type(?:face|ography)?|font[- ]weight|weight)\b[^.\n;]{0,45}\b800\s*[-–—]\s*900\b/i.test(
        brief,
      ),
  };
}

export function inspectRenderedStyles({ solidFills, heavyHeading }) {
  const visible = (element) =>
    element.getClientRects().length && getComputedStyle(element).visibility === 'visible';
  const checks = [];
  if (solidFills) {
    const elements = document.querySelectorAll('*');
    let matches = 0;
    for (const element of Array.from(elements).slice(0, 500)) {
      if (!visible(element)) continue;
      if (
        ['', '::before', '::after'].some((pseudo) => {
          const style = getComputedStyle(element, pseudo || null);
          return (
            (!pseudo || !['none', 'normal'].includes(style.content)) &&
            /\b(?:linear|radial|conic)-gradient\(/i.test(style.backgroundImage)
          );
        })
      )
        matches++;
    }
    checks.push({
      rule: 'no-gradients',
      status: matches ? 'conflict' : 'no-conflict-observed',
      matches,
    });
  }
  if (heavyHeading) {
    const visibleHeadings = Array.from(
      document.querySelectorAll('h1,[role="heading"][aria-level="1"]'),
    )
      .filter(visible)
      .slice(0, 12);
    const weights = visibleHeadings.map((heading) => getComputedStyle(heading).fontWeight);
    checks.push({
      rule: 'heading-weight-800-900',
      status: !weights.length
        ? 'manual-required'
        : weights.some((weight) => Number(weight) < 800 || Number(weight) > 900)
          ? 'conflict'
          : 'no-conflict-observed',
      weights,
    });
  }
  return checks;
}
