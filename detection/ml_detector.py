"""
UEBA-VELOX: Unsupervised Machine Learning Anomaly Detection Engine.

Provides reproducible Isolation Forest and Local Outlier Factor detectors
with median imputation, standard scaling, chronological train/validation
separation (preventing data leakage), model versioning, JSON persistence,
and explainable per-feature attribution.

ML outputs are investigative signals and must never be treated as confirmed attacks.
"""

from dataclasses import dataclass
from datetime import datetime, timezone
import json
import math
from pathlib import Path
from typing import Any, Optional

import numpy as np

from baselines.adaptive_updater import parse_utc_datetime
from detection.anomaly_explainer import AnomalyFinding, extract_feature_vector


def _c_factor(n: int) -> float:
    """Average path length of unsuccessful search in a BST of size n."""
    if n <= 1:
        return 0.0
    if n == 2:
        return 1.0
    return 2.0 * (math.log(n - 1) + 0.5772156649) - (2.0 * (n - 1) / n)


class FeaturePreprocessor:
    """Median imputer and standard scaler fitted strictly on training data."""

    def __init__(self, feature_names: Optional[list[str]] = None):
        self.feature_names: list[str] = list(feature_names) if feature_names else []
        self.medians: np.ndarray = np.array([], dtype=np.float64)
        self.means: np.ndarray = np.array([], dtype=np.float64)
        self.stds: np.ndarray = np.array([], dtype=np.float64)
        self.fitted: bool = False

    def fit(self, windows: list[dict[str, Any]]) -> "FeaturePreprocessor":
        if not windows:
            raise ValueError("Cannot fit preprocessor on empty windows.")

        vectors = [extract_feature_vector(w) for w in windows]
        if not self.feature_names:
            all_names = sorted({name for vec in vectors for name in vec.keys()})
            if not all_names:
                raise ValueError("No numeric features found in training windows.")
            self.feature_names = all_names

        mat = np.full((len(vectors), len(self.feature_names)), np.nan, dtype=np.float64)
        for row_idx, vec in enumerate(vectors):
            for col_idx, fname in enumerate(self.feature_names):
                if fname in vec:
                    mat[row_idx, col_idx] = vec[fname]

        medians = np.nanmedian(mat, axis=0)
        medians = np.where(np.isnan(medians), 0.0, medians)
        imputed = np.where(np.isnan(mat), medians, mat)

        means = np.mean(imputed, axis=0)
        stds = np.std(imputed, axis=0)
        stds = np.where(stds < 1e-9, 1.0, stds)

        self.medians = medians
        self.means = means
        self.stds = stds
        self.fitted = True
        return self

    def transform(self, windows: list[dict[str, Any]]) -> np.ndarray:
        if not self.fitted:
            raise RuntimeError("FeaturePreprocessor must be fitted before transform().")

        mat = np.empty((len(windows), len(self.feature_names)), dtype=np.float64)
        for row_idx, win in enumerate(windows):
            vec = extract_feature_vector(win)
            for col_idx, fname in enumerate(self.feature_names):
                val = vec.get(fname)
                mat[row_idx, col_idx] = self.medians[col_idx] if val is None else float(val)

        return (mat - self.means) / self.stds

    def to_dict(self) -> dict[str, Any]:
        return {
            "feature_names": self.feature_names,
            "medians": self.medians.tolist(),
            "means": self.means.tolist(),
            "stds": self.stds.tolist(),
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "FeaturePreprocessor":
        prep = cls(feature_names=list(data["feature_names"]))
        prep.medians = np.asarray(data["medians"], dtype=np.float64)
        prep.means = np.asarray(data["means"], dtype=np.float64)
        prep.stds = np.asarray(data["stds"], dtype=np.float64)
        prep.fitted = True
        return prep


class IsolationForestDetector:
    """Reproducible numpy Isolation Forest for unsupervised anomaly scoring."""

    def __init__(
        self,
        n_estimators: int = 50,
        max_samples: int = 128,
        random_state: int = 42,
    ):
        if n_estimators <= 0 or max_samples < 4:
            raise ValueError("Invalid IsolationForest parameters.")
        self.n_estimators = n_estimators
        self.max_samples = max_samples
        self.random_state = random_state
        self.trees: list[dict[str, Any]] = []
        self.sample_size_: int = 0

    def _build_tree(
        self,
        X: np.ndarray,
        depth: int,
        max_depth: int,
        rng: np.random.Generator,
    ) -> dict[str, Any]:
        n_rows, n_cols = X.shape
        if depth >= max_depth or n_rows <= 1:
            return {"leaf": True, "size": int(n_rows)}

        # Pick a non-constant feature if available
        cols = rng.permutation(n_cols)
        split_col = None
        min_v = 0.0
        max_v = 0.0
        for c in cols:
            col_vals = X[:, c]
            c_min = float(np.min(col_vals))
            c_max = float(np.max(col_vals))
            if c_max > c_min:
                split_col = int(c)
                min_v = c_min
                max_v = c_max
                break

        if split_col is None:
            return {"leaf": True, "size": int(n_rows)}

        threshold = float(rng.uniform(min_v, max_v))
        left_mask = X[:, split_col] < threshold
        return {
            "leaf": False,
            "feature": split_col,
            "threshold": threshold,
            "left": self._build_tree(X[left_mask], depth + 1, max_depth, rng),
            "right": self._build_tree(X[~left_mask], depth + 1, max_depth, rng),
        }

    def _path_length(self, row: np.ndarray, node: dict[str, Any], depth: int) -> float:
        if node["leaf"]:
            return depth + _c_factor(int(node["size"]))
        if row[node["feature"]] < node["threshold"]:
            return self._path_length(row, node["left"], depth + 1)
        return self._path_length(row, node["right"], depth + 1)

    def fit(self, X: np.ndarray) -> "IsolationForestDetector":
        n_rows = X.shape[0]
        if n_rows < 4:
            raise ValueError("Need at least 4 training samples for IsolationForest.")

        rng = np.random.default_rng(self.random_state)
        self.sample_size_ = min(self.max_samples, n_rows)
        max_depth = max(1, int(math.ceil(math.log2(self.sample_size_))))

        self.trees = []
        for _ in range(self.n_estimators):
            idx = rng.choice(n_rows, size=self.sample_size_, replace=False)
            self.trees.append(self._build_tree(X[idx], 0, max_depth, rng))
        return self

    def score_samples(self, X: np.ndarray) -> np.ndarray:
        if not self.trees:
            raise RuntimeError("IsolationForestDetector is not fitted.")
        norm = _c_factor(self.sample_size_)
        if norm <= 0:
            return np.full(X.shape[0], 0.5, dtype=np.float64)

        scores = np.empty(X.shape[0], dtype=np.float64)
        for i in range(X.shape[0]):
            avg_depth = sum(self._path_length(X[i], t, 0) for t in self.trees) / len(self.trees)
            scores[i] = 2.0 ** (-avg_depth / norm)
        return scores

    def to_dict(self) -> dict[str, Any]:
        return {
            "n_estimators": self.n_estimators,
            "max_samples": self.max_samples,
            "random_state": self.random_state,
            "sample_size_": self.sample_size_,
            "trees": self.trees,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "IsolationForestDetector":
        det = cls(
            n_estimators=int(data["n_estimators"]),
            max_samples=int(data["max_samples"]),
            random_state=int(data["random_state"]),
        )
        det.sample_size_ = int(data["sample_size_"])
        det.trees = list(data["trees"])
        return det


class LocalOutlierFactorDetector:
    """Novelty-scoring Local Outlier Factor against a fitted training manifold."""

    def __init__(self, n_neighbors: int = 10):
        if n_neighbors < 2:
            raise ValueError("n_neighbors must be at least 2.")
        self.n_neighbors = n_neighbors
        self.train_X_: Optional[np.ndarray] = None
        self.train_k_dist_: Optional[np.ndarray] = None
        self.train_lrd_: Optional[np.ndarray] = None

    def fit(self, X: np.ndarray) -> "LocalOutlierFactorDetector":
        n = X.shape[0]
        if n <= self.n_neighbors:
            raise ValueError("Training sample count must exceed n_neighbors.")

        dists = np.linalg.norm(X[:, None, :] - X[None, :, :], axis=2)
        np.fill_diagonal(dists, np.inf)
        sorted_idx = np.argsort(dists, axis=1)[:, : self.n_neighbors]
        k_dist = dists[np.arange(n)[:, None], sorted_idx][:, -1]

        lrd = np.empty(n, dtype=np.float64)
        for i in range(n):
            nbrs = sorted_idx[i]
            reach = np.maximum(k_dist[nbrs], dists[i, nbrs])
            mean_reach = float(np.mean(reach))
            lrd[i] = 1.0 / max(mean_reach, 1e-6)

        self.train_X_ = X.copy()
        self.train_k_dist_ = k_dist
        self.train_lrd_ = lrd
        return self

    def score_samples(self, X: np.ndarray) -> np.ndarray:
        """Return bounded anomaly score in [0.0, 1.0) where higher means more outlying."""
        if self.train_X_ is None or self.train_k_dist_ is None or self.train_lrd_ is None:
            raise RuntimeError("LocalOutlierFactorDetector is not fitted.")

        dists = np.linalg.norm(X[:, None, :] - self.train_X_[None, :, :], axis=2)
        nbr_idx = np.argsort(dists, axis=1)[:, : self.n_neighbors]

        scores = np.empty(X.shape[0], dtype=np.float64)
        for i in range(X.shape[0]):
            nbrs = nbr_idx[i]
            reach = np.maximum(self.train_k_dist_[nbrs], dists[i, nbrs])
            lrd_x = 1.0 / max(float(np.mean(reach)), 1e-6)
            lof_ratio = float(np.mean(self.train_lrd_[nbrs])) / max(lrd_x, 1e-6)
            # Map LOF ratio (normal ~ 1.0, outlier > 1.5) smoothly to [0, 1)
            scores[i] = 1.0 - math.exp(-max(0.0, lof_ratio - 1.0))
        return scores


@dataclass(frozen=True)
class ModelEvaluationReport:
    """Validation metrics from chronological train/validation split."""

    model_version: str
    algorithm: str
    train_count: int
    validation_count: int
    threshold: float
    validation_flagged_rate: float
    validation_score_p95: float
    validation_score_max: float
    trained_at: str


class MLAnomalyDetector:
    """
    Versioned unsupervised ML detector wrapping preprocessing, Isolation Forest,
    train/validation calibration, and per-feature explainability.
    """

    def __init__(
        self,
        model_version: str = "iforest-v1",
        n_estimators: int = 50,
        max_samples: int = 128,
        random_state: int = 42,
        validation_fraction: float = 0.2,
        calibration_quantile: float = 0.99,
    ):
        if not (0.05 <= validation_fraction <= 0.5):
            raise ValueError("validation_fraction must be between 0.05 and 0.5.")
        self.model_version = model_version
        self.validation_fraction = validation_fraction
        self.calibration_quantile = calibration_quantile
        self.preprocessor = FeaturePreprocessor()
        self.model = IsolationForestDetector(
            n_estimators=n_estimators,
            max_samples=max_samples,
            random_state=random_state,
        )
        self.threshold: float = 0.65
        self.evaluation_report: Optional[ModelEvaluationReport] = None

    def config_version_key(self) -> tuple[Any, ...]:
        """Return deterministic ML configuration and hyperparameter version key."""
        return (
            self.model_version,
            int(self.model.n_estimators),
            int(self.model.max_samples),
            int(self.model.random_state),
            float(self.validation_fraction),
            float(self.calibration_quantile),
        )

    def train_and_validate(self, windows: list[dict[str, Any]]) -> ModelEvaluationReport:
        """
        Split windows chronologically (preventing data leakage), fit preprocessor
        and Isolation Forest strictly on training slice, and calibrate threshold
        on the validation slice.
        """

        if len(windows) < 10:
            raise ValueError("At least 10 feature windows are required for train/validation split.")

        ordered = sorted(
            windows,
            key=lambda w: parse_utc_datetime(w.get("window_start")) or datetime.min.replace(tzinfo=timezone.utc),
        )
        val_count = max(2, int(len(ordered) * self.validation_fraction))
        train_windows = ordered[:-val_count]
        val_windows = ordered[-val_count:]

        X_train = self.preprocessor.fit(train_windows).transform(train_windows)
        self.model.fit(X_train)

        X_val = self.preprocessor.transform(val_windows)
        val_scores = self._combined_scores(X_val)

        calibrated = float(np.quantile(val_scores, self.calibration_quantile))
        self.threshold = max(0.58, min(0.95, calibrated))

        flagged_rate = float(np.mean(val_scores > self.threshold))
        report = ModelEvaluationReport(
            model_version=self.model_version,
            algorithm="isolation_forest",
            train_count=len(train_windows),
            validation_count=len(val_windows),
            threshold=round(self.threshold, 4),
            validation_flagged_rate=round(flagged_rate, 4),
            validation_score_p95=round(float(np.percentile(val_scores, 95)), 4),
            validation_score_max=round(float(np.max(val_scores)), 4),
            trained_at=datetime.now(timezone.utc).isoformat(),
        )
        self.evaluation_report = report
        return report

    def _explain_sample(self, scaled_row: np.ndarray, raw_vec: dict[str, float]) -> dict[str, dict[str, Any]]:
        """Identify top contributing features by standardized magnitude."""
        contributions: list[tuple[str, float, float, float]] = []
        for idx, fname in enumerate(self.preprocessor.feature_names):
            z = float(scaled_row[idx])
            if abs(z) >= 1.5:
                contributions.append((
                    fname,
                    z,
                    raw_vec.get(fname, float(self.preprocessor.medians[idx])),
                    float(self.preprocessor.means[idx]),
                ))
        contributions.sort(key=lambda item: abs(item[1]), reverse=True)
        return {
            fname: {
                "observed": round(obs, 4),
                "training_mean": round(t_mean, 4),
                "standardized_deviation": round(z, 4),
            }
            for fname, z, obs, t_mean in contributions[:5]
        }

    def _combined_scores(self, X: np.ndarray) -> np.ndarray:
        """
        Combine Isolation Forest structural anomaly score with standardized
        out-of-distribution magnitude so spikes on zero-variance benign
        features are still detected reliably.
        """
        if_scores = self.model.score_samples(X)
        rms_z = np.sqrt(np.mean(np.square(X), axis=1))
        dist_scores = 1.0 - np.exp(-rms_z / 3.0)
        return np.maximum(if_scores, dist_scores)

    def detect(self, windows: list[dict[str, Any]]) -> list[AnomalyFinding]:
        """Score windows and emit explainable ML AnomalyFindings above threshold."""
        if not windows:
            return []

        X = self.preprocessor.transform(windows)
        if_scores = self.model.score_samples(X)
        scores = self._combined_scores(X)
        findings: list[AnomalyFinding] = []

        for idx, win in enumerate(windows):
            raw_score = float(scores[idx])
            if raw_score <= self.threshold:
                continue

            # Map [threshold, 1.0] into [0.45, 1.0] severity scale
            norm_score = 0.45 + 0.55 * min(1.0, (raw_score - self.threshold) / max(1.0 - self.threshold, 0.05))
            raw_vec = extract_feature_vector(win)
            deviations = self._explain_sample(X[idx], raw_vec)
            top_feats = ", ".join(deviations.keys()) if deviations else "multivariate_profile"

            findings.append(
                AnomalyFinding.create(
                    detector_type="ml",
                    anomaly_type="ml_isolation_forest_outlier",
                    source_id=str(win["source_id"]),
                    entity_type=str(win["entity_type"]),
                    entity_key_hash=str(win["entity_key_hash"]),
                    window_start=str(win["window_start"]),
                    window_end=str(win["window_end"]),
                    score=norm_score,
                    confidence=0.70,
                    reason=(
                        f"Unsupervised ML anomaly score {raw_score:.3f} exceeded "
                        f"calibrated threshold {self.threshold:.3f} (top features: {top_feats})."
                    ),
                    feature_deviations=deviations,
                    baseline_comparison={
                        "model_version": self.model_version,
                        "raw_iforest_score": round(float(if_scores[idx]), 4),
                        "combined_ml_score": round(raw_score, 4),
                        "threshold": round(self.threshold, 4),
                    },
                )
            )

        return findings

    def save_json(self, path: Path) -> None:
        """Persist fitted preprocessor and Isolation Forest safely as JSON."""
        payload = {
            "model_version": self.model_version,
            "threshold": self.threshold,
            "validation_fraction": self.validation_fraction,
            "calibration_quantile": self.calibration_quantile,
            "preprocessor": self.preprocessor.to_dict(),
            "model": self.model.to_dict(),
        }
        target = Path(path).expanduser()
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(json.dumps(payload, indent=2), encoding="utf-8")

    @classmethod
    def load_json(cls, path: Path) -> "MLAnomalyDetector":
        """Load serialized MLAnomalyDetector from JSON without pickle."""
        data = json.loads(Path(path).expanduser().read_text(encoding="utf-8"))
        det = cls(
            model_version=str(data["model_version"]),
            validation_fraction=float(data["validation_fraction"]),
            calibration_quantile=float(data["calibration_quantile"]),
        )
        det.threshold = float(data["threshold"])
        det.preprocessor = FeaturePreprocessor.from_dict(data["preprocessor"])
        det.model = IsolationForestDetector.from_dict(data["model"])
        return det
