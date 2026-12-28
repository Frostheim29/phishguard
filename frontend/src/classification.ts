export type AssessmentCategory = 'safe' | 'flagged' | 'unverifiable'

type Assessment = {
  verdict: string
  risk_level: string
  risk_score: number
}

export function assessmentCategory(item: Assessment): AssessmentCategory {
  if (/unverifiable/i.test(item.verdict) || /unverifiable/i.test(item.risk_level)) return 'unverifiable'
  if (/safe/i.test(item.verdict) || (item.risk_score < 30 && /low/i.test(item.risk_level))) return 'safe'
  return 'flagged'
}

export function assessmentTone(item: Assessment): AssessmentCategory | 'warning' | 'danger' {
  const category = assessmentCategory(item)
  if (category !== 'flagged') return category
  return /high|critical/i.test(item.risk_level) ? 'danger' : 'warning'
}

export function assessmentStats(items: Assessment[]) {
  const categories = items.map(assessmentCategory)
  const safe = categories.filter(category => category === 'safe').length
  const flagged = categories.filter(category => category === 'flagged').length
  const unverifiable = categories.filter(category => category === 'unverifiable').length
  const classified = safe + flagged
  const classifiedItems = items.filter(item => assessmentCategory(item) !== 'unverifiable')
  return {
    safe, flagged, unverifiable, classified,
    high: items.filter(item => /high|critical/i.test(item.risk_level)).length,
    avg: classifiedItems.reduce((total, item) => total + item.risk_score, 0) / (classifiedItems.length || 1),
  }
}
