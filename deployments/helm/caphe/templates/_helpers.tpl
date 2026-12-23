{{- define "caphe.name" -}}caphe{{- end -}}
{{- define "caphe.labels" -}}
app.kubernetes.io/name: {{ include "caphe.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end -}}
{{- define "caphe.clusterImage" -}}
{{- if .Values.image.digest -}}
{{- if not (regexMatch "^sha256:[0-9a-f]{64}$" .Values.image.digest) -}}{{ fail "image.digest must be a sha256 digest" }}{{- end -}}
{{ .Values.image.repository }}@{{ .Values.image.digest }}
{{- else -}}
{{ .Values.image.repository }}:{{ .Values.image.tag }}
{{- end -}}
{{- end -}}
{{- define "caphe.uiImage" -}}
{{- if .Values.ui.image.digest -}}
{{- if not (regexMatch "^sha256:[0-9a-f]{64}$" .Values.ui.image.digest) -}}{{ fail "ui.image.digest must be a sha256 digest" }}{{- end -}}
{{ .Values.ui.image.repository }}@{{ .Values.ui.image.digest }}
{{- else -}}
{{ .Values.ui.image.repository }}:{{ .Values.ui.image.tag }}
{{- end -}}
{{- end -}}
