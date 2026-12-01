import modelParameters from '~~/model-params/al-params.json';
import type { ModelParameters } from '~/types/model-params.types';

const parametersByCategory: ModelParameters = modelParameters;

/** Returns the bundled model parameters for a category or the default. */
export function readModelParams(category: string): ModelParameters[string] {
  return parametersByCategory[category] ?? modelParameters.default;
}
