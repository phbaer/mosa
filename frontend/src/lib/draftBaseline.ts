/** One finding's assessment as the server returned it, in either spelling. */
type StoredAnalysis = Record<string, any>

const compared = (analysis: StoredAnalysis) => JSON.stringify([
    analysis.analysisState || analysis.analysis_state || 'NOT_SET',
    analysis.analysisDetails ?? analysis.analysis_details ?? '',
    Boolean(analysis.isSuppressed ?? analysis.is_suppressed),
])

/**
 * Whether the server holds another assessment than the one a draft started
 * from. A finding the draft knew nothing about counts as unchanged: the
 * server has nothing to compare it with either.
 */
export const changedSinceDraft = (
    baseline: Record<string, StoredAnalysis>,
    fresh: Record<string, StoredAnalysis>,
): boolean => Object.entries(fresh).some(([findingId, analysis]) => {
    const seen = baseline[findingId]
    return seen !== undefined && compared(seen) !== compared(analysis)
})
