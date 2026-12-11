"""Model Sentinel v2.1: rata-rata berbobot dari dua pipeline yang memakai fitur yang sama.

  - regresi logistik (fitur numerik terskala + TF-IDF char n-gram 3-5)
  - RandomForest terkalibrasi (fitur yang sama)

Modul ini harus tetap bisa diimpor saat app.py memuat model (joblib butuh nama kelasnya).
"""
import numpy as np
from sklearn.calibration import CalibratedClassifierCV
from sklearn.ensemble import RandomForestClassifier
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import FeatureUnion, Pipeline
from sklearn.preprocessing import FunctionTransformer, StandardScaler

from url_features import numeric_matrix


def _features():
    numeric = Pipeline([('num', FunctionTransformer(numeric_matrix)), ('scale', StandardScaler())])
    tfidf = TfidfVectorizer(analyzer='char_wb', ngram_range=(3, 5), max_features=2000, lowercase=True)
    return FeatureUnion([('numeric', numeric), ('tfidf', tfidf)])


def build_members(n_samples, seed=42):
    lr = Pipeline([('features', _features()),
                   ('clf', LogisticRegression(C=3.0, class_weight='balanced', max_iter=3000))])
    forest = RandomForestClassifier(n_estimators=300, min_samples_leaf=2, class_weight='balanced',
                                    n_jobs=-1, random_state=seed)
    method = 'isotonic' if n_samples >= 2000 else 'sigmoid'
    rf = Pipeline([('features', _features()),
                   ('clf', CalibratedClassifierCV(forest, method=method, cv=3))])
    return [(0.5, lr), (0.5, rf)]


class EnsembleModel:
    def __init__(self, members):
        self.members = members          # daftar (bobot, pipeline)

    def fit(self, X, y):
        for _, pipe in self.members:
            pipe.fit(X, y)
        return self

    def predict_proba(self, X):
        total = sum(w for w, _ in self.members)
        out = sum(w * pipe.predict_proba(X) for w, pipe in self.members)
        return out / total

    @property
    def lr_member(self):
        return self.members[0][1]
