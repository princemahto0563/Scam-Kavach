import React, { useState } from 'react';
import {
  ArrowRight,
  Award,
  CheckCircle2,
  HelpCircle,
  MessageSquareWarning,
  RotateCcw,
  ShieldCheck,
  XCircle,
} from 'lucide-react';
import type { Language } from '../../types/scan';
import { pickText, translations } from '../../data/translations';
import {
  getQuizSummaryText,
  QUIZ_FINAL_TIPS,
  scoreQuizAnswers,
  spotTheScamScenarios,
} from '../../data/quizScenarios';
import { SectionHeading } from '../common/SectionHeading';

interface SpotTheScamQuizProps {
  language: Language;
}

export const SpotTheScamQuiz: React.FC<SpotTheScamQuizProps> = ({ language }) => {
  const [currentIndex, setCurrentIndex] = useState(0);
  const [selectedOptionId, setSelectedOptionId] = useState<string | null>(null);
  const [submittedByScenario, setSubmittedByScenario] = useState<Record<string, string>>({});
  const [isCompleted, setIsCompleted] = useState(false);

  const totalCount = spotTheScamScenarios.length;
  const scenario = spotTheScamScenarios[currentIndex];
  const submittedOptionId = scenario ? submittedByScenario[scenario.id] : undefined;
  const isSubmitted = Boolean(submittedOptionId);

  const runningScore = scoreQuizAnswers(submittedByScenario, spotTheScamScenarios);

  const handleSelectOption = (optionId: string) => {
    if (isSubmitted) return;
    setSelectedOptionId(optionId);
  };

  const handleCheckAnswer = () => {
    if (!scenario || !selectedOptionId || isSubmitted) return;
    setSubmittedByScenario((prev) => ({
      ...prev,
      [scenario.id]: selectedOptionId,
    }));
  };

  const handleNext = () => {
    if (currentIndex < totalCount - 1) {
      setCurrentIndex((prev) => prev + 1);
      setSelectedOptionId(null);
    } else {
      setIsCompleted(true);
    }
  };

  const handleRestart = () => {
    setCurrentIndex(0);
    setSelectedOptionId(null);
    setSubmittedByScenario({});
    setIsCompleted(false);
  };

  const progressPct = isCompleted
    ? 100
    : Math.round(((currentIndex + (isSubmitted ? 1 : 0)) / totalCount) * 100);

  return (
    <section id="spot-the-scam-quiz" className="pt-2">
      <SectionHeading
        eyebrow="INTERACTIVE DRILL"
        title={pickText(translations.quiz.title, language)}
        subtitle={pickText(translations.quiz.subtitle, language)}
        rightSlot={
          <div className="inline-flex items-center gap-2 rounded-md border border-[#14213D]/25 bg-[#FFFFFF] px-3 py-1.5 font-mono text-xs font-semibold text-[#14213D]">
            <HelpCircle className="h-4 w-4 text-[#D97706]" aria-hidden="true" />
            <span>
              {pickText(translations.quiz.scoreLabel, language)}: {runningScore.correctCount}/
              {totalCount}
            </span>
          </div>
        }
      />

      <div className="rounded-lg border border-[#14213D]/25 bg-[#FFFFFF] p-5 shadow-xs sm:p-6">
        {/* Progress Header */}
        <div className="mb-5">
          <div className="mb-2 flex items-center justify-between text-xs font-semibold text-[#475569]">
            <span className="font-mono uppercase tracking-wider">
              {isCompleted
                ? pickText(translations.quiz.finalTitle, language)
                : `${pickText(translations.quiz.progressLabel, language)} ${currentIndex + 1} ${pickText(translations.quiz.ofLabel, language)} ${totalCount}`}
            </span>
            <span className="font-mono tabular-nums">{progressPct}%</span>
          </div>
          <div
            className="h-2 w-full overflow-hidden rounded-xs border border-[#D6CFC2] bg-[#F1ECE3]"
            role="progressbar"
            aria-valuenow={progressPct}
            aria-valuemin={0}
            aria-valuemax={100}
            aria-label={pickText(translations.quiz.title, language)}
          >
            <div
              className="h-full bg-[#D97706] transition-all duration-300"
              style={{ width: `${progressPct}%` }}
            />
          </div>
        </div>

        {isCompleted ? (
          <div className="space-y-5">
            <div className="rounded-md border border-[#15803D]/35 bg-[#F0FDF4] p-5">
              <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
                <div className="flex items-start gap-3">
                  <Award className="mt-0.5 h-6 w-6 shrink-0 text-[#15803D]" aria-hidden="true" />
                  <div>
                    <h3 className="font-display text-lg font-bold text-[#14213D]">
                      {pickText(translations.quiz.scoreLabel, language)}: {runningScore.correctCount}{' '}
                      / {totalCount}
                    </h3>
                    <p className="mt-1 text-sm leading-relaxed text-[#14213D]">
                      {getQuizSummaryText(runningScore.correctCount, totalCount, language)}
                    </p>
                  </div>
                </div>

                <button
                  type="button"
                  onClick={handleRestart}
                  className="inline-flex min-h-[40px] shrink-0 items-center justify-center gap-1.5 rounded-md border border-[#14213D] bg-[#FFFFFF] px-4 py-2 text-xs font-bold text-[#14213D] transition-colors hover:bg-[#F1ECE3] focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[#D97706]"
                >
                  <RotateCcw className="h-3.5 w-3.5" aria-hidden="true" />
                  <span>{pickText(translations.quiz.retakeBtn, language)}</span>
                </button>
              </div>
            </div>

            <div className="rounded-md border border-[#D6CFC2] bg-[#FAF7F2] p-5">
              <h4 className="flex items-center gap-2 font-display text-base font-bold text-[#14213D]">
                <ShieldCheck className="h-4 w-4 text-[#15803D]" aria-hidden="true" />
                <span>{pickText(translations.quiz.tipsHeading, language)}</span>
              </h4>
              <ul className="mt-3 list-disc space-y-2 pl-5 text-sm leading-relaxed text-[#14213D]">
                {QUIZ_FINAL_TIPS[language].map((tip, idx) => (
                  <li key={idx}>{tip}</li>
                ))}
              </ul>
            </div>
          </div>
        ) : (
          <div className="space-y-5">
            {/* Synthetic Scenario Message Sheet */}
            <div>
              <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
                <h3 className="font-display text-lg font-bold text-[#14213D]">
                  {pickText(scenario.categoryTitle, language)}
                </h3>
                <span className="inline-flex items-center gap-1.5 rounded border border-[#D6CFC2] bg-[#F1ECE3] px-2.5 py-0.5 font-mono text-[10px] font-semibold text-[#475569]">
                  <MessageSquareWarning className="h-3 w-3 text-[#B45309]" aria-hidden="true" />
                  <span>{pickText(scenario.senderType, language)}</span>
                </span>
              </div>

              <div className="rounded-md border border-[#D6CFC2] bg-[#FAF7F2] p-4">
                <div className="answer-sheet-lines border-l-2 border-[#B91C1C]/45 pl-3.5">
                  <p className="font-mono text-xs leading-relaxed text-[#14213D] [overflow-wrap:anywhere] sm:text-sm">
                    {pickText(scenario.sampleMessage, language)}
                  </p>
                </div>
              </div>
            </div>

            {/* Multiple-Choice Question */}
            <div>
              <p className="mb-3 text-sm font-bold text-[#14213D] sm:text-base">
                {pickText(scenario.questionPrompt, language)}
              </p>

              <div
                role="radiogroup"
                aria-label={pickText(scenario.questionPrompt, language)}
                className="space-y-2.5"
              >
                {scenario.options.map((opt, idx) => {
                  const isChosen =
                    (isSubmitted ? submittedOptionId : selectedOptionId) === opt.id;
                  const letter = String.fromCharCode(65 + idx);

                  let cardClasses =
                    'border-[#D6CFC2] bg-[#FFFFFF] text-[#14213D] hover:border-[#14213D] hover:bg-[#FAF7F2]';
                  if (!isSubmitted && isChosen) {
                    cardClasses = 'border-[#14213D] bg-[#FFFBEB] font-semibold text-[#14213D]';
                  } else if (isSubmitted && opt.isCorrect) {
                    cardClasses = 'border-[#15803D] bg-[#F0FDF4] text-[#14213D]';
                  } else if (isSubmitted && isChosen && !opt.isCorrect) {
                    cardClasses = 'border-[#B91C1C] bg-[#FEF2F2] text-[#14213D]';
                  }

                  return (
                    <button
                      key={opt.id}
                      type="button"
                      role="radio"
                      aria-checked={isChosen}
                      disabled={isSubmitted}
                      onClick={() => handleSelectOption(opt.id)}
                      className={`flex min-h-[46px] w-full items-start gap-3 rounded-md border p-3.5 text-left text-xs leading-relaxed transition-colors sm:text-sm focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[#D97706] disabled:cursor-default ${cardClasses}`}
                    >
                      <span
                        className={`mt-0.5 inline-flex h-6 w-6 shrink-0 items-center justify-center rounded-full border font-mono text-xs font-bold ${
                          isSubmitted && opt.isCorrect
                            ? 'border-[#15803D] bg-[#15803D] text-[#FFFFFF]'
                            : isSubmitted && isChosen && !opt.isCorrect
                              ? 'border-[#B91C1C] bg-[#B91C1C] text-[#FFFFFF]'
                              : isChosen
                                ? 'border-[#14213D] bg-[#14213D] text-[#FFFFFF]'
                                : 'border-[#D6CFC2] bg-[#F1ECE3] text-[#14213D]'
                        }`}
                      >
                        {letter}
                      </span>
                      <span className="flex-1">{pickText(opt.label, language)}</span>
                      {isSubmitted && opt.isCorrect && (
                        <CheckCircle2
                          className="mt-0.5 h-4 w-4 shrink-0 text-[#15803D]"
                          aria-hidden="true"
                        />
                      )}
                      {isSubmitted && isChosen && !opt.isCorrect && (
                        <XCircle
                          className="mt-0.5 h-4 w-4 shrink-0 text-[#B91C1C]"
                          aria-hidden="true"
                        />
                      )}
                    </button>
                  );
                })}
              </div>
            </div>

            {/* Educational Feedback Area */}
            {isSubmitted && (
              <div aria-live="polite" className="space-y-3 rounded-md border border-[#D6CFC2] bg-[#FAF7F2] p-4">
                {(() => {
                  const chosen = scenario.options.find((o) => o.id === submittedOptionId);
                  if (!chosen) return null;
                  return (
                    <div
                      className={`rounded border p-3 text-xs leading-relaxed sm:text-sm ${
                        chosen.isCorrect
                          ? 'border-[#15803D]/40 bg-[#F0FDF4] text-[#14213D]'
                          : 'border-[#B91C1C]/40 bg-[#FEF2F2] text-[#14213D]'
                      }`}
                    >
                      <p className="font-bold">
                        {pickText(chosen.explanation, language)}
                      </p>
                    </div>
                  );
                })()}

                <div>
                  <p className="mb-1.5 font-mono text-[11px] font-semibold uppercase tracking-wide text-[#475569]">
                    {pickText(translations.quiz.otherOptionsHeading, language)}
                  </p>
                  <ul className="space-y-1.5 text-xs leading-relaxed text-[#475569]">
                    {scenario.options
                      .filter((o) => o.id !== submittedOptionId)
                      .map((other) => (
                        <li
                          key={other.id}
                          className={`rounded border px-3 py-2 ${
                            other.isCorrect
                              ? 'border-[#15803D]/35 bg-[#F0FDF4] font-medium text-[#14213D]'
                              : 'border-[#D6CFC2] bg-[#FFFFFF]'
                          }`}
                        >
                          {pickText(other.explanation, language)}
                        </li>
                      ))}
                  </ul>
                </div>

                <div className="rounded border border-[#D97706]/40 bg-[#FFFBEB] px-3 py-2.5 text-xs text-[#14213D]">
                  <span className="font-mono font-bold uppercase tracking-wide text-[#B45309]">
                    {pickText(translations.quiz.takeawayHeading, language)}:{' '}
                  </span>
                  <span>{pickText(scenario.safetyTakeaway, language)}</span>
                </div>
              </div>
            )}

            {/* Action Bar */}
            <div className="flex flex-wrap items-center justify-end gap-2 border-t border-[#D6CFC2]/70 pt-4">
              {!isSubmitted ? (
                <button
                  type="button"
                  disabled={!selectedOptionId}
                  onClick={handleCheckAnswer}
                  className="inline-flex min-h-[42px] items-center justify-center gap-2 rounded-md border border-[#14213D] bg-[#14213D] px-5 py-2 text-xs font-bold text-[#FFFFFF] transition-colors hover:bg-[#1E2E52] disabled:cursor-not-allowed disabled:opacity-45 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[#D97706]"
                >
                  <span>{pickText(translations.quiz.checkAnswerBtn, language)}</span>
                </button>
              ) : (
                <button
                  type="button"
                  onClick={handleNext}
                  className="inline-flex min-h-[42px] items-center justify-center gap-2 rounded-md border border-[#14213D] bg-[#14213D] px-5 py-2 text-xs font-bold text-[#FFFFFF] transition-colors hover:bg-[#1E2E52] focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[#D97706]"
                >
                  <span>
                    {currentIndex < totalCount - 1
                      ? pickText(translations.quiz.nextQuestionBtn, language)
                      : pickText(translations.quiz.finishQuizBtn, language)}
                  </span>
                  <ArrowRight className="h-4 w-4 text-[#D97706]" aria-hidden="true" />
                </button>
              )}
            </div>
          </div>
        )}
      </div>
    </section>
  );
};
