import type { HeadResult } from '../net/http-head.js';
import type { Handshake } from '../net/probe.js';
import { FINDING_IDS, type Finding, type Grade } from './catalogue.js';
import { gradeCertificate } from './grade-certificate.js';
import { gradeHsts } from './grade-http.js';
import { gradeKeyExchange, pqVerdict } from './grade-kex.js';
import { gradeProtocols } from './grade-protocol.js';
import type { ProbeOutcomes } from './probes.js';
import type { CertificateFacts, WorstGrade } from './result.js';

export interface EndpointFacts {
  baseline: Handshake;
  outcomes: ProbeOutcomes;
  /** The HSTS request's result; null when --no-http. */
  headers: HeadResult | null;
}

export interface GradeContext {
  now: Date;
  pqFailAfter: Date | null;
  /** Name the certificate must cover: the SNI, or the IP address. */
  certificateName: string;
  port: number;
  hasHttpInput: boolean;
}

export interface Graded {
  findings: Finding[];
  certificate: CertificateFacts | null;
  pqKex: boolean | null;
  worstGrade: WorstGrade;
}

const SEVERITY: Record<Grade, number> = { pass: 0, info: 0, warn: 1, fail: 2 };

/** The most severe grade among findings, with info counting as pass. */
export function worstGradeOf(findings: Finding[]): WorstGrade {
  let worst: WorstGrade = 'pass';
  for (const finding of findings) {
    if (SEVERITY[finding.grade] > SEVERITY[worst]) {
      worst = finding.grade === 'info' ? 'pass' : finding.grade;
    }
  }
  return worst;
}

/** Grades everything learned about an endpoint into findings in catalogue order. */
export function gradeEndpoint(facts: EndpointFacts, context: GradeContext): Graded {
  const isPqFailing = context.pqFailAfter !== null && context.now.getTime() >= context.pqFailAfter.getTime();
  const certificate = gradeCertificate(facts.baseline, context.certificateName, context.now);
  const findings: Finding[] = [];
  if (context.hasHttpInput) {
    findings.push({ id: 'input.http_url', grade: 'info', message: `http:// input audited over HTTPS on port ${context.port}`, detail: { port: context.port }, remediation: null });
  }
  findings.push(
    ...gradeKeyExchange(facts.baseline, facts.outcomes, isPqFailing),
    ...gradeProtocols(facts.baseline, facts.outcomes),
    ...certificate.findings,
  );
  if (facts.headers !== null) {
    findings.push(gradeHsts(facts.headers));
  }
  findings.sort((first, second) => FINDING_IDS.indexOf(first.id) - FINDING_IDS.indexOf(second.id));
  return {
    findings,
    certificate: certificate.facts,
    pqKex: pqVerdict(facts.baseline, facts.outcomes),
    worstGrade: worstGradeOf(findings),
  };
}
