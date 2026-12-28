package analyze

import "fmt"

// Explain says in one sentence why calibration decided v, from its
// structured fields alone (status is the response's own status). It is
// what -explain-cal prints for findings and for suppressed clusters.
func Explain(v Verdict, status int) string {
	var s string
	switch v.Stage {
	case StageRequestError:
		s = "no answer (request failed)"
	case StageRateLimited:
		s = "rate-limited (429) even after retries, so not actually tested"
	case StageNotFoundStatus:
		s = fmt.Sprintf("status %d means not found", status)
	case StageUncalibrated:
		s = "no not-found baseline could be learned for this directory"
	case StageJSONStructure:
		s = fmt.Sprintf("same JSON keys as the status-%d not-found answer, and its %d fixed value(s) match", v.BaselineStatus, v.FixedFields)
	case StageShape:
		s = fmt.Sprintf("same page shape as the status-%d not-found page (distance %d, same-page limit %d)", v.BaselineStatus, v.Distance, v.Threshold)
	case StageShapeSymmetric:
		s = fmt.Sprintf("same page shape as the status-%d not-found page once the guessed word is removed from both (distance %d, limit %d)", v.BaselineStatus, v.Distance, v.Threshold)
	case StageVocabulary:
		s = fmt.Sprintf("made of the changing not-found page's own words (%.0f%% new words, limit %.0f%%)", 100*v.NovelRatio, 100*v.NovelLimit)
	case StageSlashRedirect:
		s = "a redirect that only collapsed // in the requested path"
	case StageNewRedirect:
		s = fmt.Sprintf("a %d redirect that no not-found probe produced", status)
	case StageNoBaselineMatch:
		switch {
		case v.Threshold > 0:
			s = fmt.Sprintf("differs from the closest status-%d not-found page (distance %d, same-page limit %d)", v.BaselineStatus, v.Distance, v.Threshold)
		default:
			s = fmt.Sprintf("no not-found probe answered with status %d", status)
		}
		if v.JSONDiff != "" {
			s += "; JSON keys against the not-found answer: " + v.JSONDiff
		}
	case StageListedInIndex:
		s = "named in the directory's own file listing"
	default:
		s = v.Reason
	}
	switch v.Override {
	case "":
	case "promoted":
		s = "promoted back into the findings by the operator (calibration: " + s + ")"
	case "-mc", "-mr", "-mt":
		s = "shown by " + v.Override + " (calibration: " + s + ")"
	default:
		s = "hidden by " + v.Override + " (calibration: " + s + ")"
	}
	return s
}
