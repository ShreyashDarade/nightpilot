{{- define "tp.name" -}}{{ .Chart.Name }}{{- end -}}
{{- define "tp.fullname" -}}{{ printf "%s-%s" .Release.Name .Chart.Name | trunc 50 | trimSuffix "-" }}{{- end -}}
{{- define "tp.labels" -}}
app.kubernetes.io/name: {{ include "tp.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version }}
{{- end -}}
{{- define "tp.selector" -}}
app.kubernetes.io/name: {{ include "tp.name" .root }}
app.kubernetes.io/instance: {{ .root.Release.Name }}
app.kubernetes.io/component: {{ .component }}
{{- end -}}
{{- define "tp.image" -}}
{{- $reg := .root.Values.global.imageRegistry -}}
{{- /* image.digest.<image name> = sha256:... pins the reference as name:tag@sha256:<digest> (compose pins its third-party images the same way) */ -}}
{{- $dig := index (.root.Values.image.digest | default dict) .name | default "" -}}
{{- $ref := ternary (printf "%s/%s:%s" $reg .name .root.Values.image.tag) (printf "%s:%s" .name .root.Values.image.tag) (ne $reg "") -}}
{{- if $dig }}{{ printf "%s@%s" $ref $dig }}{{ else }}{{ $ref }}{{ end -}}
{{- end -}}
{{- define "tp.secretEnv" -}}
- name: {{ .env }}
  valueFrom:
    secretKeyRef:
      name: {{ .root.Values.existingSecret }}
      key: {{ .key }}
{{- end -}}
{{/* environment shared by the API and the migrations/config jobs */}}
{{- define "tp.apiEnv" -}}
{{ include "tp.secretEnv" (dict "root" . "env" "TP_APP_DB_PASSWORD" "key" .Values.existingSecretKeys.appDbPassword) }}
{{ include "tp.secretEnv" (dict "root" . "env" "TP_REDIS_PASSWORD" "key" .Values.existingSecretKeys.redisPassword) }}
{{ include "tp.secretEnv" (dict "root" . "env" "TP_JWT_SECRET" "key" .Values.existingSecretKeys.jwtSecret) }}
{{ include "tp.secretEnv" (dict "root" . "env" "TP_RUN_TOKEN_SECRET" "key" .Values.existingSecretKeys.runTokenSecret) }}
{{ include "tp.secretEnv" (dict "root" . "env" "TP_METRICS_TOKEN" "key" .Values.existingSecretKeys.metricsToken) }}
{{ include "tp.secretEnv" (dict "root" . "env" "TP_OIDC_CLIENT_SECRET" "key" .Values.existingSecretKeys.oidcClientSecret) }}
- name: TP_DATABASE_URL
  value: "postgresql://{{ .Values.postgres.appUser }}:$(TP_APP_DB_PASSWORD)@{{ .Values.postgres.host }}:{{ .Values.postgres.port }}/{{ .Values.postgres.database }}?sslmode={{ .Values.postgres.sslmode }}"
- name: TP_REDIS_URL
  value: "{{ if .Values.redis.tls }}rediss{{ else }}redis{{ end }}://:$(TP_REDIS_PASSWORD)@{{ .Values.redis.host }}:{{ .Values.redis.port }}/0"
- name: TP_SECRETS_PROVIDER
  value: file
- name: TP_SECRETS_KEY_FILE
  value: /run/secrets/tp/secrets_key
{{- end -}}
{{- define "tp.datasetsClaim" -}}
{{- if .Values.datasets.existingClaim }}{{ .Values.datasets.existingClaim }}{{ else }}{{ printf "%s-datasets" (include "tp.fullname" .) }}{{ end -}}
{{- end -}}
{{- define "tp.dataClaim" -}}
{{- if .Values.dataVolume.existingClaim }}{{ .Values.dataVolume.existingClaim }}{{ else }}{{ printf "%s-data" (include "tp.fullname" .) }}{{ end -}}
{{- end -}}
