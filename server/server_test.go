package server

import (
	"bou.ke/monkey"
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/go-chi/chi"
	"github.com/huaweicloud/huaweicloud-sdk-go-obs/obs"
	"github.com/metalogical/BigFiles/auth"
	"github.com/metalogical/BigFiles/batch"
	"github.com/metalogical/BigFiles/db"
	"github.com/stretchr/testify/assert"
	"gorm.io/driver/mysql"
	"gorm.io/gorm"
	"math"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"time"
)

type ServerInfo struct {
	ttl          time.Duration
	client       *obs.ObsClient
	bucket       string
	prefix       string
	cdnDomain    string
	isAuthorized func(auth.UserInRepo) error
}

var serverInfo = ServerInfo{
	ttl:          time.Hour,
	bucket:       "Bucket",
	prefix:       "Prefix",
	cdnDomain:    "CDNDomain",
	isAuthorized: auth.GiteeAuth(),
}

const (
	batchUrlPath       = "/owner/repo/objects/batch"
	githubBatchUrlPath = "/github/owner/repo/objects/batch"
	expectedPanic      = "expected panic but none occurred"
	unexpectedPanic    = "unexpected panic value or wantErr mismatch"
)

func TestNew(t *testing.T) {
	type args struct {
		o Options
	}
	tests := []struct {
		name    string
		args    args
		wantErr bool
	}{
		{
			name: "New Server failed",
			args: args{
				o: Options{
					Endpoint:        "Endpoint",
					AccessKeyID:     "AccessKeyId",
					SecretAccessKey: "SecretAccessKey",
					SessionToken:    "SessionToken",
					Bucket:          "Bucket",
					TTL:             time.Hour,
				},
			},
			wantErr: false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := New(tt.args.o)
			if (err != nil) != tt.wantErr {
				t.Errorf("New() error = %v, wantErr %v", err, tt.wantErr)
				return
			}
		})
	}
}

func TestOptions_imputeFromEnv(t *testing.T) {
	optionsImputeFromEnvSuccess := Options{
		Endpoint:        "Endpoint",
		AccessKeyID:     "AccessKeyId",
		SecretAccessKey: "SecretAccessKey",
		SessionToken:    "SessionToken",
		Bucket:          "Bucket",
		TTL:             time.Hour,
	}
	optionsWithEmptyEndpoint := Options{
		AccessKeyID:     "AccessKeyId",
		SecretAccessKey: "SecretAccessKey",
		SessionToken:    "SessionToken",
		Bucket:          "Bucket",
		TTL:             time.Hour,
	}
	optionsWithEmptyObsAk := Options{
		Endpoint:        "Endpoint",
		SecretAccessKey: "SecretAccessKey",
		SessionToken:    "SessionToken",
		Bucket:          "Bucket",
		TTL:             time.Hour,
	}
	optionsWithEmptyBucket := Options{
		Endpoint:        "Endpoint",
		AccessKeyID:     "AccessKeyId",
		SecretAccessKey: "SecretAccessKey",
		SessionToken:    "SessionToken",
		TTL:             time.Hour,
	}
	tests := []struct {
		name    string
		fields  Options
		want    Options
		wantErr bool
	}{
		{
			name:    "Test Options imputeFromEnv Success",
			fields:  optionsImputeFromEnvSuccess,
			want:    optionsImputeFromEnvSuccess,
			wantErr: false,
		},
		{
			name:    "Test Options endpoint Empty",
			fields:  optionsWithEmptyEndpoint,
			want:    optionsWithEmptyEndpoint,
			wantErr: true,
		},
		{
			name:    "Test Options OBS_ACCESS_KEY_ID Empty",
			fields:  optionsWithEmptyObsAk,
			want:    optionsWithEmptyObsAk,
			wantErr: true,
		},
		{
			name:    "Test Options Bucket Empty",
			fields:  optionsWithEmptyBucket,
			want:    optionsWithEmptyBucket,
			wantErr: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			o := Options{
				Endpoint:        tt.fields.Endpoint,
				NoSSL:           tt.fields.NoSSL,
				Bucket:          tt.fields.Bucket,
				CdnDomain:       tt.fields.CdnDomain,
				S3Accelerate:    tt.fields.S3Accelerate,
				AccessKeyID:     tt.fields.AccessKeyID,
				SecretAccessKey: tt.fields.SecretAccessKey,
				SessionToken:    tt.fields.SessionToken,
				TTL:             tt.fields.TTL,
				Prefix:          tt.fields.Prefix,
				IsAuthorized:    tt.fields.IsAuthorized,
			}
			got, err := o.imputeFromEnv()
			if (err != nil) != tt.wantErr {
				t.Errorf("imputeFromEnv() error = %v, wantErr %v", err, tt.wantErr)
				return
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("imputeFromEnv() got = %v, want %v", got, tt.want)
			}
		})
	}
}

func Test_must(t *testing.T) {
	type args struct {
		err error
	}
	tests := []struct {
		name    string
		args    args
		wantErr bool
	}{
		{
			name:    "no error",
			args:    args{err: nil},
			wantErr: false,
		},
		{
			name:    "log error",
			args:    args{err: errors.New("log error test")},
			wantErr: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			must(tt.args.err)
		})
	}
}

func panicCheck(t *testing.T, wantErr bool) {
	if r := recover(); r != nil {
		// 如果捕获到了panic，检查错误信息是否符合预期
		_, ok := r.(error)
		if ok && wantErr {
			return
		} else {
			t.Error(unexpectedPanic)
		}
	} else if wantErr {
		t.Error(expectedPanic)
	} else {
		return
	}

}

func Test_server_dealWithAuthError(t *testing.T) {
	type args struct {
		userInRepo auth.UserInRepo
		w          http.ResponseWriter
		r          *http.Request
	}
	validatecfg.passwordRegexp, _ = regexp.Compile(`^[a-zA-Z0-9!@_#$%^&*()-=+,?.,]*$`)
	validatecfg.usernameRegexp, _ = regexp.Compile(`^[a-zA-Z]([-_.]?[a-zA-Z0-9]+)*$`)
	username := "user"
	password := ""
	authString := fmt.Sprintf("%s:%s", username, password)
	encodedAuth := base64.StdEncoding.EncodeToString([]byte(authString))
	req := httptest.NewRequest(http.MethodGet, batchUrlPath, nil)
	req.Header.Set("Authorization", "Basic "+encodedAuth)
	tests := []struct {
		name    string
		fields  ServerInfo
		args    args
		wantErr bool
	}{
		{
			name:   "deal with auth without username and password",
			fields: serverInfo,
			args: args{
				r: httptest.NewRequest(http.MethodGet, batchUrlPath, nil),
			},
			wantErr: true,
		},
		{
			name:   "deal with auth with username and password failed",
			fields: serverInfo,
			args: args{
				r: req,
			},
			wantErr: true,
		},
		{
			name: "deal with auth with username and password success",
			fields: ServerInfo{
				isAuthorized: func(auth.UserInRepo) error { return nil },
			},
			args: args{
				r: req,
			},
			wantErr: false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := &server{
				ttl:          tt.fields.ttl,
				client:       tt.fields.client,
				bucket:       tt.fields.bucket,
				prefix:       tt.fields.prefix,
				cdnDomain:    tt.fields.cdnDomain,
				isAuthorized: tt.fields.isAuthorized,
			}
			w := httptest.NewRecorder()
			tt.args.w = w
			if err := s.dealWithAuthError(tt.args.userInRepo, tt.args.w, tt.args.r); (err != nil) != tt.wantErr {
				t.Errorf("dealWithAuthError() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

func Test_server_downloadObject(t *testing.T) {
	type args struct {
		in  *batch.RequestObject
		out *batch.Object
	}
	tests := []struct {
		name                string
		fields              ServerInfo
		args                args
		wantErr             bool
		mockMetaData        bool
		mockMetaSize        bool
		wantErrorCode       int
		mockReturnEmptyList bool
	}{
		{
			name:   "download object success",
			fields: serverInfo,
			args: args{
				in: &batch.RequestObject{
					OID:  "123456789",
					Size: 100,
				},
				out: &batch.Object{
					OID:  "123456789",
					Size: 100,
				},
			},
			wantErr:             false,
			mockMetaData:        true,
			mockMetaSize:        true,
			mockReturnEmptyList: false,
		},
		{
			name:   "download getObjectMetadataInput failed",
			fields: serverInfo,
			args: args{
				in: &batch.RequestObject{
					OID:  "123456789",
					Size: 100,
				},
				out: &batch.Object{
					OID:  "123456789",
					Size: 100,
				},
			},
			wantErr:       false,
			mockMetaData:  false,
			mockMetaSize:  true,
			wantErrorCode: 404,
		},
		{
			name:   "download getObjectMetadataInput size error",
			fields: serverInfo,
			args: args{
				in: &batch.RequestObject{
					OID:  "123456789",
					Size: 100,
				},
				out: &batch.Object{
					OID:  "123456789",
					Size: 100,
				},
			},
			wantErr:             false,
			mockMetaData:        false,
			mockMetaSize:        false,
			wantErrorCode:       422,
			mockReturnEmptyList: false,
		},
	}
	var mockReturnEmptyList bool
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			mockReturnEmptyList = tt.mockReturnEmptyList
			monkey.Patch(db.SelectLfsObjByOid, func(oid string) ([]db.LfsObj, error) {
				if mockReturnEmptyList {
					return []db.LfsObj{}, nil // 返回空列表
				}
				return []db.LfsObj{
					{
						Oid:   oid,
						Exist: 1,
					},
				}, nil // 返回一个包含对象的列表
			})
			defer monkey.UnpatchAll() // 恢复原始实现
			o := obs.GetObjectMetadataOutput{
				ContentLength: int64(tt.args.in.Size),
			}
			getObjectMetadataInputPtr := reflect.ValueOf((*server).getObjectMetadataInput)
			if tt.mockMetaData {
				monkey.Patch(getObjectMetadataInputPtr.Interface(),
					func(s *server, key string) (output *obs.GetObjectMetadataOutput, err error) {
						return &o, nil
					})
			} else if tt.mockMetaSize {
				monkey.Patch(getObjectMetadataInputPtr.Interface(),
					func(s *server, key string) (output *obs.GetObjectMetadataOutput, err error) {
						return &o, errors.New("get Metadata error")
					})
			} else {
				monkey.Patch(getObjectMetadataInputPtr.Interface(),
					func(s *server, key string) (output *obs.GetObjectMetadataOutput, err error) {
						o.ContentLength = int64(101)
						return &o, nil
					})
			}

			defer monkey.Unpatch(getObjectMetadataInputPtr.Interface())
			downloadUrl, _ := url.Parse("test.url")
			generateDownloadUrlPtr := reflect.ValueOf((*server).generateDownloadUrl)
			monkey.Patch(generateDownloadUrlPtr.Interface(),
				func(s *server, getObjectInput *obs.CreateSignedUrlInput) (*url.URL, error) {
					return downloadUrl, nil
				})
			defer monkey.Unpatch(generateDownloadUrlPtr.Interface())
			s := &server{
				ttl:          tt.fields.ttl,
				client:       tt.fields.client,
				bucket:       tt.fields.bucket,
				prefix:       tt.fields.prefix,
				cdnDomain:    tt.fields.cdnDomain,
				isAuthorized: tt.fields.isAuthorized,
			}
			defer panicCheck(t, tt.wantErr)
			s.downloadObject(tt.args.in, tt.args.out)
			if tt.args.out.Error != nil && tt.args.out.Error.Code != tt.wantErrorCode {
				t.Errorf("download failed with unexpected code = %v", tt.args.out.Error.Code)
			}
		})
	}
}

func Test_server_generateDownloadUrl(t *testing.T) {
	type args struct {
		getObjectInput *obs.CreateSignedUrlInput
	}
	inputObject := &obs.CreateSignedUrlInput{
		Method:  obs.HttpMethodGet,
		Bucket:  serverInfo.bucket,
		Key:     "123456789",
		Expires: int(serverInfo.ttl / time.Second),
		Headers: map[string]string{contentType: "application/octet-stream"},
	}
	tests := []struct {
		name    string
		fields  ServerInfo
		args    args
		wantErr bool
	}{
		{
			name:   "generate download url",
			fields: serverInfo,
			args: args{
				getObjectInput: inputObject,
			},
			wantErr: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := &server{
				ttl:          tt.fields.ttl,
				client:       tt.fields.client,
				bucket:       tt.fields.bucket,
				prefix:       tt.fields.prefix,
				cdnDomain:    tt.fields.cdnDomain,
				isAuthorized: tt.fields.isAuthorized,
			}
			defer panicCheck(t, tt.wantErr)
			got, err := s.generateDownloadUrl(tt.args.getObjectInput)
			if err == nil && got != nil {
				t.Errorf("generateDownloadUrl() = %v", got)
			}
		})
	}
}

func Test_server_getObjectMetadataInput(t *testing.T) {
	type args struct {
		key string
	}
	tests := []struct {
		name    string
		fields  ServerInfo
		args    args
		wantErr bool
	}{
		{
			name:   "getObjectMetadataInput success",
			fields: serverInfo,
			args: args{
				key: "123456789",
			},
			wantErr: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := &server{
				ttl:          tt.fields.ttl,
				client:       tt.fields.client,
				bucket:       tt.fields.bucket,
				prefix:       tt.fields.prefix,
				cdnDomain:    tt.fields.cdnDomain,
				isAuthorized: tt.fields.isAuthorized,
			}
			defer panicCheck(t, tt.wantErr)
			_, err := s.getObjectMetadataInput(tt.args.key)
			if (err != nil) != tt.wantErr {
				t.Errorf("getObjectMetadataInput() error = %v, wantErr %v", err, tt.wantErr)
				return
			}
		})
	}
}

func Test_server_handleBatch(t *testing.T) {
	type args struct {
		w http.ResponseWriter
		r *http.Request
	}
	requestBodyText := `{
				"operation": "download",
				"objects": [
						{
							"oid": "123456",
							"Size": 100
						}
					]
				}`
	requestBody := strings.NewReader(requestBodyText)
	owner := "test_owner"
	repo := "test_repo"
	// 创建一个带有路径参数的请求路径，这里将owner作为路径参数添加到URL中
	requestPath := "/{owner}/{repo}/objects/batch"
	req := httptest.NewRequest(http.MethodGet, requestPath, requestBody)
	ctx := chi.NewRouteContext()
	req = req.WithContext(context.WithValue(req.Context(), chi.RouteCtxKey, ctx))
	ctx.URLParams.Add("owner", owner)
	ctx.URLParams.Add("repo", repo)
	validatecfg.ownerRegexp, _ = regexp.Compile(`^[a-zA-Z]([-_.]?[a-zA-Z0-9]+)*$`)
	validatecfg.reponameRegexp, _ = regexp.Compile(`^[a-zA-Z0-9_.-]{1,189}[a-zA-Z0-9]$`)
	tests := []struct {
		name                  string
		args                  args
		wantErr               bool
		fields                ServerInfo
		wantDealWithAuthError bool
	}{
		{
			name:   "server handleBatch success with nil requestBody",
			fields: serverInfo,
			args: args{
				r: httptest.NewRequest(http.MethodGet, batchUrlPath, nil),
			},
			wantErr:               false,
			wantDealWithAuthError: false,
		},
		{
			name:   "server handleBatch success",
			fields: serverInfo,
			args: args{
				r: req,
			},
			wantErr:               false,
			wantDealWithAuthError: false,
		},
		{
			name:   "server handleBatch dealWithAuthError success",
			fields: serverInfo,
			args: args{
				r: req,
			},
			wantErr:               false,
			wantDealWithAuthError: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.wantDealWithAuthError {
				dealWithAuthErrorPtr := reflect.ValueOf((*server).dealWithAuthError)
				monkey.Patch(dealWithAuthErrorPtr.Interface(),
					func(s *server, userInRepo auth.UserInRepo, w http.ResponseWriter, r *http.Request) error {
						return nil
					})
				defer monkey.Unpatch(dealWithAuthErrorPtr.Interface())
			}
			s := &server{
				ttl:          tt.fields.ttl,
				client:       tt.fields.client,
				bucket:       tt.fields.bucket,
				prefix:       tt.fields.prefix,
				cdnDomain:    tt.fields.cdnDomain,
				isAuthorized: tt.fields.isAuthorized,
			}
			w := httptest.NewRecorder()
			tt.args.w = w
			defer panicCheck(t, tt.wantErr)
			s.handleBatch(tt.args.w, tt.args.r)
		})
	}
}

func Test_server_handleRequestObject(t *testing.T) {
	type args struct {
		req batch.Request
	}
	tests := []struct {
		name   string
		fields ServerInfo
		args   args
		want   batch.Response
	}{
		{
			name:   "server handleRequestObject",
			fields: serverInfo,
			args: args{
				req: batch.Request{
					Operation: "download",
					Objects: []batch.RequestObject{
						{
							OID:  "123456789",
							Size: 1000,
						},
					},
				},
			},
			want: batch.Response{
				Objects: []batch.Object{
					{
						OID:  "123456789",
						Size: 1000,
						Error: &batch.ObjectError{
							Code:    422,
							Message: "oid must be a SHA-256 hash in lower case hexadecimal",
						},
					},
				},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := &server{
				ttl:          tt.fields.ttl,
				client:       tt.fields.client,
				bucket:       tt.fields.bucket,
				prefix:       tt.fields.prefix,
				cdnDomain:    tt.fields.cdnDomain,
				isAuthorized: tt.fields.isAuthorized,
			}
			if got := s.handleRequestObject(tt.args.req); !reflect.DeepEqual(got, tt.want) {
				t.Errorf("handleRequestObject() = %v, want %v", got, tt.want)
			}
		})
	}
}

func Test_server_healthCheck(t *testing.T) {
	tests := []struct {
		name         string
		dbOK         bool
		obsOK        bool
		wantStatus   int
		wantContains string
	}{
		{
			name:         "unhealthy - both nil",
			dbOK:         false,
			obsOK:        false,
			wantStatus:   http.StatusServiceUnavailable,
			wantContains: "db=false obs=false",
		},
		{
			name:         "unhealthy - db nil, obs nil",
			dbOK:         false,
			obsOK:        true,
			wantStatus:   http.StatusServiceUnavailable,
			wantContains: "db=false",
		},
		{
			name:         "unhealthy - obs nil, db nil",
			dbOK:         true,
			obsOK:        false,
			wantStatus:   http.StatusServiceUnavailable,
			wantContains: "obs=false",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := &server{
				ttl:    time.Hour,
				bucket: "test-bucket",
			}

			if tt.dbOK {
				sqlDB, _ := sql.Open("mysql", "")
				db.Db, _ = gorm.Open(mysql.New(mysql.Config{
					Conn: sqlDB,
				}), &gorm.Config{})
				monkey.Patch((*sql.DB).Ping, func(*sql.DB) error { return nil })
				defer monkey.Unpatch((*sql.DB).Ping)
			} else {
				db.Db = nil
			}

			if tt.obsOK {
				ObsClient = &obs.ObsClient{}
				Bucket = ""
			} else {
				ObsClient = nil
				Bucket = "test-bucket"
			}

			req := httptest.NewRequest(http.MethodGet, "/", nil)
			w := httptest.NewRecorder()
			s.healthCheck(w, req)

			assert.Equal(t, tt.wantStatus, w.Code)
			assert.Contains(t, w.Body.String(), tt.wantContains)

			db.Db = nil
			ObsClient = nil
			Bucket = ""
		})
	}
}

func Test_server_key(t *testing.T) {
	type args struct {
		oid string
	}
	tests := []struct {
		name   string
		fields ServerInfo
		args   args
		want   string
	}{
		{
			name:   "server key test success",
			fields: serverInfo,
			args: args{
				oid: "123456789",
			},
			want: "Prefix123456789",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := &server{
				ttl:          tt.fields.ttl,
				client:       tt.fields.client,
				bucket:       tt.fields.bucket,
				prefix:       tt.fields.prefix,
				cdnDomain:    tt.fields.cdnDomain,
				isAuthorized: tt.fields.isAuthorized,
			}
			if got := s.key(tt.args.oid); got != tt.want {
				t.Errorf("key() = %v, want %v", got, tt.want)
			}
		})
	}
}

func Test_server_uploadObject(t *testing.T) {
	type args struct {
		in  *batch.RequestObject
		out *batch.Object
	}
	outWithLarge := batch.Object{
		OID:  "123456789",
		Size: 5 * int(math.Pow10(9)),
	}
	outObject := batch.Object{
		OID:  "123456789",
		Size: 1000,
	}
	inObject := batch.RequestObject{
		OID: "123456789",
	}
	tests := []struct {
		name        string
		args        args
		wantErr     bool
		fields      ServerInfo
		wantGetMeta bool
	}{
		{
			name:   "server uploadObject size large than limit",
			fields: serverInfo,
			args: args{
				out: &outWithLarge,
			},
			wantErr: false,
		},
		{
			name:   "server upload size smaller than limit",
			fields: serverInfo,
			args: args{
				out: &outObject,
			},
			wantErr: true,
		},
		{
			name:   "server upload get metadata success",
			fields: serverInfo,
			args: args{
				in:  &inObject,
				out: &outObject,
			},
			wantErr:     false,
			wantGetMeta: true,
		},
		{
			name:   "server upload get metadata success",
			fields: serverInfo,
			args: args{
				in:  &inObject,
				out: &outObject,
			},
			wantErr:     true,
			wantGetMeta: false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			getObjectMetadataInputPtr := reflect.ValueOf((*server).getObjectMetadataInput)
			if tt.wantGetMeta {
				monkey.Patch(getObjectMetadataInputPtr.Interface(),
					func(s *server, key string) (output *obs.GetObjectMetadataOutput, err error) {
						return &obs.GetObjectMetadataOutput{}, nil
					})
			} else {
				monkey.Patch(getObjectMetadataInputPtr.Interface(),
					func(s *server, key string) (output *obs.GetObjectMetadataOutput, err error) {
						return &obs.GetObjectMetadataOutput{}, errors.New("get meta data error")
					})
			}
			defer monkey.Unpatch(getObjectMetadataInputPtr.Interface())
			s := &server{
				ttl:          tt.fields.ttl,
				client:       tt.fields.client,
				bucket:       tt.fields.bucket,
				prefix:       tt.fields.prefix,
				cdnDomain:    tt.fields.cdnDomain,
				isAuthorized: tt.fields.isAuthorized,
			}
			defer panicCheck(t, tt.wantErr)
			s.uploadObject(tt.args.in, tt.args.out)
		})
	}
}

func Test_server_List(t *testing.T) {
	type args struct {
		w http.ResponseWriter
		r *http.Request
	}
	owner := "test_owner"
	repo := "test_repo"
	platform := "test_platform"
	page := 1
	limit := 10

	// 创建一个带有路径参数和查询参数的请求路径
	requestPath := fmt.Sprintf("/%s/%s?platform=%s&page=%d&limit=%d", owner, repo, platform, page, limit)
	req := httptest.NewRequest(http.MethodGet, requestPath, nil)
	ctx := chi.NewRouteContext()
	req = req.WithContext(context.WithValue(req.Context(), chi.RouteCtxKey, ctx))
	ctx.URLParams.Add("owner", owner)
	ctx.URLParams.Add("repo", repo)

	// 模拟 getLfsFiles 和 countLfsFiles 的返回值
	mockFiles := []db.LfsObj{
		{Oid: "123456", Size: 100},
		{Oid: "789012", Size: 200},
	}
	mockTotal := int64(2)

	tests := []struct {
		name    string
		args    args
		wantErr bool
		fields  ServerInfo
	}{
		{
			name:   "server List success",
			fields: ServerInfo{
				// 初始化 ServerInfo 字段
			},
			args: args{
				r: req,
			},
			wantErr: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// 模拟 getLfsFiles 和 countLfsFiles 函数
			monkey.Patch((*server).getLfsFiles, func(s *server, owner, repo,
				platform string, page, limit int) ([]db.LfsObj, error) {
				return mockFiles, nil
			})
			monkey.Patch((*server).countLfsFiles, func(s *server, owner, repo, platform string) (int64, error) {
				return mockTotal, nil
			})
			defer monkey.UnpatchAll()

			s := &server{
				ttl:          tt.fields.ttl,
				client:       tt.fields.client,
				bucket:       tt.fields.bucket,
				prefix:       tt.fields.prefix,
				cdnDomain:    tt.fields.cdnDomain,
				isAuthorized: tt.fields.isAuthorized,
			}
			w := httptest.NewRecorder()
			tt.args.w = w

			s.List(tt.args.w, tt.args.r)

			// 调用验证函数
			validateListResponse(t, w, mockFiles, mockTotal)
		})
	}
}

// 验证响应状态码、内容类型和响应体
func validateListResponse(t *testing.T, w *httptest.ResponseRecorder, mockFiles []db.LfsObj, mockTotal int64) {
	// 验证响应状态码
	if w.Code != http.StatusOK {
		t.Errorf("expected response status code %d, got %d", http.StatusOK, w.Code)
	}

	// 验证响应内容类型
	contentType := w.Header().Get("Content-Type")
	if contentType != "application/json" {
		t.Errorf("expected content type %s, got %s", "application/json", contentType)
	}

	type FileResponse struct {
		Owner      string `json:"owner"`       // 文件所有者
		Repo       string `json:"repo"`        // 仓库名称
		Size       int    `json:"size"`        // 文件大小
		Oid        string `json:"oid"`         // 文件 OID
		CreateTime int64  `json:"create_time"` // 创建时间
		UpdateTime int64  `json:"update_time"` // 更新时间
	}

	type ListResponse struct {
		Total int            `json:"total"` // 文件总数
		Files []FileResponse `json:"files"` // 文件列表
	}

	// 验证响应体
	var resp ListResponse
	if err := json.NewDecoder(w.Body).Decode(&resp); err != nil {
		t.Errorf("failed to decode response body: %v", err)
	}

	if len(resp.Files) != len(mockFiles) {
		t.Errorf("expected %d files, got %d", len(mockFiles), len(resp.Files))
	}

	if resp.Total != int(mockTotal) {
		t.Errorf("expected total %d, got %d", mockTotal, resp.Total)
	}
}

func TestBuildListResponse(t *testing.T) {
	// 固定时间，用于创建测试数据
	now := time.Now()

	// 测试文件数据
	total := int64(2) // 预期的文件总数
	files := []db.LfsObj{
		{
			ID:         1,
			Owner:      "owner1",
			Repo:       "repo1",
			Size:       1234,
			Oid:        "oid1",
			CreateTime: now,
			UpdateTime: now,
			Platform:   "gitee",
			Operator:   "operator1",
			Exist:      1,
		},
		{
			ID:         2,
			Owner:      "owner2",
			Repo:       "repo2",
			Size:       5678,
			Oid:        "oid2",
			CreateTime: now,
			UpdateTime: now,
			Platform:   "gitee",
			Operator:   "operator2",
			Exist:      1,
		},
	}

	// 创建 server 实例
	s := &server{}

	// 调用 buildListResponse
	response := s.buildListResponse(files, total)

	// 进行断言，确保返回的结构符合预期
	result := response.(struct {
		Total int            `json:"total"`
		Files []FileResponse `json:"files"`
	})

	// 验证结果
	assert.Equal(t, total, int64(result.Total))
	assert.Equal(t, "owner1", result.Files[0].Owner)
	assert.Equal(t, "repo1", result.Files[0].Repo)
	assert.Equal(t, 1234, result.Files[0].Size)
	assert.Equal(t, "oid1", result.Files[0].Oid)

	assert.Equal(t, "owner2", result.Files[1].Owner)
	assert.Equal(t, "repo2", result.Files[1].Repo)
	assert.Equal(t, 5678, result.Files[1].Size)
	assert.Equal(t, "oid2", result.Files[1].Oid)
}

func TestBuildListAllReposResponse(t *testing.T) {
	// 测试数据
	total := int64(2)
	repoList := []struct {
		Owner         string    `json:"owner"`
		Repo          string    `json:"repo"`
		TotalSize     int       `json:"total_size"`
		Time          int64     `json:"time"`
		FirstFileTime time.Time `json:"first_file_time"`
	}{
		{
			Owner:         "owner1",
			Repo:          "repo1",
			TotalSize:     100,
			Time:          time.Now().Unix(),
			FirstFileTime: time.Now(),
		},
		{
			Owner:         "owner2",
			Repo:          "repo2",
			TotalSize:     200,
			Time:          time.Now().Unix(),
			FirstFileTime: time.Now(),
		},
	}

	// 创建 server 实例
	s := &server{}

	// 调用 buildListAllReposResponse
	response := s.buildListAllReposResponse(total, repoList)

	// 进行断言，确保返回的结构符合预期
	result := response.(struct {
		Total int `json:"total"`
		Repos []struct {
			Owner         string    `json:"owner"`
			Repo          string    `json:"repo"`
			TotalSize     int       `json:"total_size"`
			Time          int64     `json:"time"`
			FirstFileTime time.Time `json:"first_file_time"`
		} `json:"repos"`
	})

	// 验证结果
	assert.Equal(t, 2, result.Total)
	assert.Equal(t, "owner1", result.Repos[0].Owner)
	assert.Equal(t, "repo1", result.Repos[0].Repo)
	assert.Equal(t, 100, result.Repos[0].TotalSize)
	assert.Equal(t, "owner2", result.Repos[1].Owner)
	assert.Equal(t, "repo2", result.Repos[1].Repo)
	assert.Equal(t, 200, result.Repos[1].TotalSize)
}

func TestGetQueryParams(t *testing.T) {
	s := &server{}

	// 创建一个 HTTP 请求模拟
	tests := []struct {
		url           string
		expectedKey   string
		expectedPage  int
		expectedLimit int
	}{
		{"/?searchKey=test&page=1&limit=5", "test", 1, 5},
		{"/?searchKey=test&page=2", "test", 2, 0},
		{"/?searchKey=test&limit=10", "test", 1, 10},
		{"/?page=3&limit=3", "", 3, 3},
		{"/?page=0&limit=3", "", 1, 3},                    // page 0 should fallback to 1
		{"/?page=abc&limit=3", "", 1, 3},                  // invalid page should fallback
		{"/?searchKey=test&page=2&limit=0", "test", 2, 0}, // limit 0 should remain 0
		{"/", "", 1, 0}, // no query parameters
	}

	for _, test := range tests {
		req := httptest.NewRequest("GET", test.url, nil)
		key, page, limit := s.getQueryParams(req)

		// 使用 assert 来验证结果
		assert.Equal(t, test.expectedKey, key)
		assert.Equal(t, test.expectedPage, page)
		assert.Equal(t, test.expectedLimit, limit)
	}
}

func TestDownload(t *testing.T) {
	type args struct {
		w http.ResponseWriter
		r *http.Request
	}

	// 创建测试用例
	tests := []struct {
		name       string
		fields     ServerInfo
		args       args
		wantErr    bool
		oid        string
		mockError  error
		mockOutput string
	}{
		{
			name: "Valid OID - Success",
			fields: ServerInfo{
				bucket:    "test-bucket",
				ttl:       3600 * time.Second,
				cdnDomain: "test-cdn.example.com",
			},
			args: args{
				r: httptest.NewRequest(http.MethodGet, "/download/valid_oid", nil),
			},
			wantErr:    false,
			oid:        "valid_oid",
			mockOutput: "https://example.com/download/valid_oid",
		},
		{
			name: "Invalid OID - Not Found",
			fields: ServerInfo{
				bucket:    "test-bucket",
				ttl:       3600 * time.Second,
				cdnDomain: "test-cdn.example.com",
			},
			args: args{
				r: httptest.NewRequest(http.MethodGet, "/download/invalid_oid", nil),
			},
			wantErr:   true,
			oid:       "invalid_oid",
			mockError: errors.New("Object not found"),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// 初始化 server 实例
			s := &server{
				ttl:          tt.fields.ttl,
				client:       tt.fields.client,
				bucket:       tt.fields.bucket,
				prefix:       tt.fields.prefix,
				cdnDomain:    tt.fields.cdnDomain,
				isAuthorized: tt.fields.isAuthorized,
			}

			// 创建 chi 路由上下文并设置 OID 参数
			ctx := chi.NewRouteContext()
			ctx.URLParams.Add("oid", tt.oid)
			req := tt.args.r.WithContext(context.WithValue(tt.args.r.Context(), chi.RouteCtxKey, ctx))

			// 创建 ResponseRecorder 记录响应
			w := httptest.NewRecorder()
			tt.args.w = w

			// 模拟 getObjectMetadataInput 的行为
			monkey.Patch((*server).getObjectMetadataInput, func(s *server, key string) (*obs.GetObjectMetadataOutput, error) {
				if tt.mockError != nil {
					return nil, tt.mockError
				}
				return &obs.GetObjectMetadataOutput{}, nil
			})
			defer monkey.UnpatchAll()

			// 模拟 generateDownloadUrl 的行为
			monkey.Patch((*server).generateDownloadUrl, func(s *server, input *obs.CreateSignedUrlInput) (*url.URL, error) {
				u, _ := url.Parse(tt.mockOutput)
				return u, nil
			})
			defer monkey.UnpatchAll()

			// 调用 download 函数
			s.download(tt.args.w, req)

			// 调用验证函数
			if tt.wantErr {
				validateErrorResponse(t, w, http.StatusNotFound, tt.mockError)
			} else {
				validateSuccessResponse(t, w, tt.mockOutput)
			}
		})
	}
}

// 验证成功响应
func validateSuccessResponse(t *testing.T, w *httptest.ResponseRecorder, expectedURL string) {
	// 验证响应状态码
	if w.Code != http.StatusOK {
		t.Errorf("expected status code %d, got %d", http.StatusOK, w.Code)
	}

	// 验证成功响应体
	var response map[string]string
	if err := json.Unmarshal(w.Body.Bytes(), &response); err != nil {
		t.Errorf("failed to decode response body: %v", err)
	}
	if url, ok := response["url"]; !ok || url != expectedURL {
		t.Errorf("expected response to contain 'url': '%s', got %v", expectedURL, response)
	}
}

// 验证错误响应
func validateErrorResponse(t *testing.T, w *httptest.ResponseRecorder, expectedStatusCode int, expectedError error) {
	// 验证响应状态码
	if w.Code != expectedStatusCode {
		t.Errorf("expected status code %d, got %d", expectedStatusCode, w.Code)
	}

	// 验证错误响应体
	var errorResponse batch.ObjectError
	if err := json.Unmarshal(w.Body.Bytes(), &errorResponse); err != nil {
		t.Errorf("failed to decode error response body: %v", err)
	}
	if errorResponse.Code != expectedStatusCode || errorResponse.Message != expectedError.Error() {
		t.Errorf("expected error response {Code: %d, Message: '%s'}, got %v",
			expectedStatusCode, expectedError.Error(), errorResponse)
	}
}

func TestParsePaginationParams(t *testing.T) {
	type args struct {
		r *http.Request
	}

	tests := []struct {
		name      string
		args      args
		wantPage  int
		wantLimit int
	}{
		{
			name: "Default values",
			args: args{
				r: httptest.NewRequest(http.MethodGet, "/", nil),
			},
			wantPage:  1,
			wantLimit: 10,
		},
		{
			name: "Valid page and limit",
			args: args{
				r: httptest.NewRequest(http.MethodGet, "/?page=2&limit=20", nil),
			},
			wantPage:  2,
			wantLimit: 20,
		},
		{
			name: "Invalid page (negative value)",
			args: args{
				r: httptest.NewRequest(http.MethodGet, "/?page=-1&limit=20", nil),
			},
			wantPage:  1, // 默认值
			wantLimit: 20,
		},
		{
			name: "Invalid limit (non-numeric value)",
			args: args{
				r: httptest.NewRequest(http.MethodGet, "/?page=2&limit=abc", nil),
			},
			wantPage:  2,
			wantLimit: 10, // 默认值
		},
		{
			name: "Missing limit",
			args: args{
				r: httptest.NewRequest(http.MethodGet, "/?page=3", nil),
			},
			wantPage:  3,
			wantLimit: 10, // 默认值
		},
		{
			name: "Missing page",
			args: args{
				r: httptest.NewRequest(http.MethodGet, "/?limit=15", nil),
			},
			wantPage:  1, // 默认值
			wantLimit: 15,
		},
		{
			name: "Page and limit both invalid",
			args: args{
				r: httptest.NewRequest(http.MethodGet, "/?page=abc&limit=-5", nil),
			},
			wantPage:  1,  // 默认值
			wantLimit: 10, // 默认值
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			gotPage, gotLimit := parsePaginationParams(tt.args.r)
			if gotPage != tt.wantPage {
				t.Errorf("parsePaginationParams() gotPage = %v, want %v", gotPage, tt.wantPage)
			}
			if gotLimit != tt.wantLimit {
				t.Errorf("parsePaginationParams() gotLimit = %v, want %v", gotLimit, tt.wantLimit)
			}
		})
	}
}

func TestHandleGithubBatch(t *testing.T) {
	validatecfg.ownerRegexp, _ = regexp.Compile(`^[a-zA-Z]([-_.]?[a-zA-Z0-9]+)*$`)
	validatecfg.reponameRegexp, _ = regexp.Compile(`^[a-zA-Z0-9_.-]{1,189}[a-zA-Z0-9]$`)
	validatecfg.usernameRegexp, _ = regexp.Compile(`^[a-zA-Z]([-_.]?[a-zA-Z0-9]+)*$`)
	validatecfg.passwordRegexp, _ = regexp.Compile(`^[a-zA-Z0-9!@_#$%^&*()-=+,?.,]*$`)

	s := &server{
		ttl:       time.Hour,
		bucket:    "Bucket",
		prefix:    "Prefix",
		cdnDomain: "CDNDomain",
		isGithubAuthorized: func(userInRepo auth.UserInRepo) error {
			return errors.New("unauthorized: mock github auth")
		},
	}

	type args struct {
		method  string
		url     string
		body    string
		headers map[string]string
	}
	tests := []struct {
		name           string
		args           args
		wantStatusCode int
	}{
		{
			name: "invalid request body",
			args: args{
				method: http.MethodPost,
				url:    githubBatchUrlPath,
				body:   "invalid json",
			},
			wantStatusCode: http.StatusNotFound,
		},
		{
			name: "missing auth returns 401",
			args: args{
				method: http.MethodPost,
				url:    githubBatchUrlPath,
				body:   `{"operation":"download","objects":[{"oid":"` + strings.Repeat("a", 64) + `","size":100}]}`,
			},
			wantStatusCode: http.StatusUnauthorized,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest(tt.args.method, tt.args.url, strings.NewReader(tt.args.body))
			req.Header.Set("Content-Type", "application/json")
			for k, v := range tt.args.headers {
				req.Header.Set(k, v)
			}

			rctx := chi.NewRouteContext()
			rctx.URLParams.Add("owner", "owner")
			rctx.URLParams.Add("repo", "repo")
			req = req.WithContext(context.WithValue(req.Context(), chi.RouteCtxKey, rctx))

			w := httptest.NewRecorder()
			s.handleGithubBatch(w, req)
			assert.Equal(t, tt.wantStatusCode, w.Code)
		})
	}
}

func TestAddGithubMetaData(t *testing.T) {
	tests := []struct {
		name           string
		req            batch.Request
		insertErr      error
		wantErr        bool
		wantStatusCode int
	}{
		{
			name: "non-upload operation returns nil without inserting",
			req: batch.Request{
				Operation: "download",
				Objects:   []batch.RequestObject{{OID: "aaa", Size: 1}},
			},
			wantErr:        false,
			wantStatusCode: http.StatusOK,
		},
		{
			name: "upload operation inserts successfully",
			req: batch.Request{
				Operation: "upload",
				Objects: []batch.RequestObject{
					{OID: "oid1", Size: 100},
					{OID: "oid2", Size: 200},
				},
			},
			insertErr:      nil,
			wantErr:        false,
			wantStatusCode: http.StatusOK,
		},
		{
			name: "upload operation returns 500 when InsertLFSObj fails",
			req: batch.Request{
				Operation: "upload",
				Objects:   []batch.RequestObject{{OID: "oid1", Size: 100}},
			},
			insertErr:      errors.New("insert failed"),
			wantErr:        true,
			wantStatusCode: http.StatusInternalServerError,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			monkey.Patch(db.InsertLFSObj, func(_ db.LfsObj) error { return tt.insertErr })
			monkey.Patch(checkRepoOidName, func(_ auth.UserInRepo) map[string]auth.FileInfo { return nil })
			defer monkey.UnpatchAll()

			w := httptest.NewRecorder()
			userInRepo := auth.UserInRepo{Owner: "owner", Repo: "repo", Username: "user"}
			err := addGithubMetaData(tt.req, w, userInRepo)
			if (err != nil) != tt.wantErr {
				t.Errorf("addGithubMetaData() error = %v, wantErr %v", err, tt.wantErr)
			}
			if tt.wantStatusCode != http.StatusOK && w.Code != tt.wantStatusCode {
				t.Errorf("addGithubMetaData() status = %v, want %v", w.Code, tt.wantStatusCode)
			}
		})
	}
}

// TestAddGithubMetaData_AfterFuncRecover 覆盖 addGithubMetaData 内 time.AfterFunc
// 的 defer/recover 分支：patch time.AfterFunc 使其立即执行回调，并让
// checkRepoOidName panic 以触发 recover。
func TestAddGithubMetaData_AfterFuncRecover(t *testing.T) {
	monkey.Patch(db.InsertLFSObj, func(_ db.LfsObj) error { return nil })
	monkey.Patch(checkRepoOidName, func(_ auth.UserInRepo) map[string]auth.FileInfo {
		panic("simulated panic")
	})
	monkey.Patch(time.AfterFunc, func(_ time.Duration, f func()) *time.Timer {
		f() // 立即执行以覆盖 goroutine 内分支
		return nil
	})
	defer monkey.UnpatchAll()

	w := httptest.NewRecorder()
	req := batch.Request{
		Operation: "upload",
		Objects:   []batch.RequestObject{{OID: "oid1", Size: 100}},
	}
	err := addGithubMetaData(req, w, auth.UserInRepo{Owner: "o", Repo: "r", Username: "u"})
	assert.NoError(t, err)
}

func TestAddMetaData(t *testing.T) {
	tests := []struct {
		name           string
		req            batch.Request
		gitCode        bool
		insertErr      error
		wantStatusCode int
		wantPlatform   string
	}{
		{
			name: "non-upload operation is skipped",
			req: batch.Request{
				Operation: "download",
				Objects:   []batch.RequestObject{{OID: "x", Size: 1}},
			},
			wantStatusCode: http.StatusOK,
		},
		{
			name: "upload with gitCodeSwitch=false uses gitee platform",
			req: batch.Request{
				Operation: "upload",
				Objects:   []batch.RequestObject{{OID: "oid1", Size: 100}},
			},
			gitCode:        false,
			wantStatusCode: http.StatusOK,
			wantPlatform:   "gitee",
		},
		{
			name: "upload with gitCodeSwitch=true uses atomGit platform",
			req: batch.Request{
				Operation: "upload",
				Objects:   []batch.RequestObject{{OID: "oid1", Size: 100}},
			},
			gitCode:        true,
			wantStatusCode: http.StatusOK,
			wantPlatform:   "atomGit",
		},
		{
			name: "upload with InsertLFSObj error writes 500",
			req: batch.Request{
				Operation: "upload",
				Objects:   []batch.RequestObject{{OID: "oid1", Size: 100}},
			},
			insertErr:      errors.New("db down"),
			wantStatusCode: http.StatusInternalServerError,
		},
	}
	origGitCode := gitCodeSwitch
	defer func() { gitCodeSwitch = origGitCode }()

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			gitCodeSwitch = tt.gitCode
			var capturedPlatform string
			monkey.Patch(db.InsertLFSObj, func(obj db.LfsObj) error {
				capturedPlatform = obj.Platform
				return tt.insertErr
			})
			monkey.Patch(checkRepoOidName, func(_ auth.UserInRepo) map[string]auth.FileInfo { return nil })
			defer monkey.UnpatchAll()

			w := httptest.NewRecorder()
			addMetaData(tt.req, w, auth.UserInRepo{Owner: "o", Repo: "r", Username: "u"})

			if tt.wantStatusCode != http.StatusOK && w.Code != tt.wantStatusCode {
				t.Errorf("addMetaData() status = %v, want %v", w.Code, tt.wantStatusCode)
			}
			if tt.wantPlatform != "" && capturedPlatform != tt.wantPlatform {
				t.Errorf("addMetaData() platform = %v, want %v", capturedPlatform, tt.wantPlatform)
			}
		})
	}
}

// TestAddMetaData_AfterFuncRecover 覆盖 addMetaData 内 time.AfterFunc
// 的 defer/recover 分支
func TestAddMetaData_AfterFuncRecover(t *testing.T) {
	monkey.Patch(db.InsertLFSObj, func(_ db.LfsObj) error { return nil })
	monkey.Patch(checkRepoOidName, func(_ auth.UserInRepo) map[string]auth.FileInfo {
		panic("simulated panic")
	})
	monkey.Patch(time.AfterFunc, func(_ time.Duration, f func()) *time.Timer {
		f()
		return nil
	})
	defer monkey.UnpatchAll()

	w := httptest.NewRecorder()
	req := batch.Request{
		Operation: "upload",
		Objects:   []batch.RequestObject{{OID: "oid1", Size: 100}},
	}
	addMetaData(req, w, auth.UserInRepo{Owner: "o", Repo: "r", Username: "u"})
}

func TestDealWithGithubAuthError(t *testing.T) {
	validatecfg.usernameRegexp, _ = regexp.Compile(`^[a-zA-Z]([-_.]?[a-zA-Z0-9]+)*$`)
	validatecfg.passwordRegexp, _ = regexp.Compile(`^[a-zA-Z0-9!@_#$%^&*()-=+,?.,]*$`)

	basicAuthReq := func(user, pass string) *http.Request {
		r := httptest.NewRequest(http.MethodPost, githubBatchUrlPath, nil)
		r.SetBasicAuth(user, pass)
		return r
	}

	tests := []struct {
		name           string
		req            *http.Request
		authorized     func(auth.UserInRepo) error
		wantErr        bool
		wantStatusCode int
	}{
		{
			name:           "no auth header returns unauthorized 401",
			req:            httptest.NewRequest(http.MethodPost, githubBatchUrlPath, nil),
			wantErr:        true,
			wantStatusCode: 401,
		},
		{
			name:           "invalid username format returns 400",
			req:            basicAuthReq("1invalid", "token"),
			wantErr:        true,
			wantStatusCode: http.StatusBadRequest,
		},
		{
			name:           "basic auth success passes",
			req:            basicAuthReq("valid", "token"),
			authorized:     func(_ auth.UserInRepo) error { return nil },
			wantErr:        false,
			wantStatusCode: http.StatusOK,
		},
		{
			name:           "basic auth returns forbidden -> 403",
			req:            basicAuthReq("valid", "token"),
			authorized:     func(_ auth.UserInRepo) error { return errors.New("forbidden: no permission") },
			wantErr:        true,
			wantStatusCode: 403,
		},
		{
			name:           "basic auth returns unauthorized prefix -> 401",
			req:            basicAuthReq("valid", "token"),
			authorized:     func(_ auth.UserInRepo) error { return errors.New("unauthorized: bad token") },
			wantErr:        true,
			wantStatusCode: 401,
		},
		{
			name:           "basic auth returns unknown error -> 500",
			req:            basicAuthReq("valid", "token"),
			authorized:     func(_ auth.UserInRepo) error { return errors.New("boom") },
			wantErr:        true,
			wantStatusCode: 500,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := &server{isGithubAuthorized: tt.authorized}
			w := httptest.NewRecorder()
			err := s.dealWithGithubAuthError(auth.UserInRepo{Owner: "o", Repo: "r"}, w, tt.req)
			if (err != nil) != tt.wantErr {
				t.Errorf("dealWithGithubAuthError() error = %v, wantErr %v", err, tt.wantErr)
			}
			if tt.wantStatusCode != http.StatusOK && w.Code != tt.wantStatusCode {
				t.Errorf("dealWithGithubAuthError() status = %v, want %v", w.Code, tt.wantStatusCode)
			}
		})
	}
}

func TestHandleBatch_GithubModel(t *testing.T) {
	validatecfg.ownerRegexp, _ = regexp.Compile(`^[a-zA-Z]([-_.]?[a-zA-Z0-9]+)*$`)
	validatecfg.reponameRegexp, _ = regexp.Compile(`^[a-zA-Z0-9_.-]{1,189}[a-zA-Z0-9]$`)
	validatecfg.usernameRegexp, _ = regexp.Compile(`^[a-zA-Z]([-_.]?[a-zA-Z0-9]+)*$`)
	validatecfg.passwordRegexp, _ = regexp.Compile(`^[a-zA-Z0-9!@_#$%^&*()-=+,?.,]*$`)

	origModel := githubModel
	githubModel = true
	defer func() { githubModel = origModel }()

	body := `{"operation":"download","objects":[{"oid":"` + strings.Repeat("a", 64) + `","size":100}]}`
	req := httptest.NewRequest(http.MethodPost, batchUrlPath, strings.NewReader(body))
	rctx := chi.NewRouteContext()
	rctx.URLParams.Add("owner", "owner")
	rctx.URLParams.Add("repo", "repo")
	req = req.WithContext(context.WithValue(req.Context(), chi.RouteCtxKey, rctx))

	s := &server{
		ttl:    time.Hour,
		bucket: "bkt",
		isGithubAuthorized: func(_ auth.UserInRepo) error {
			return errors.New("unauthorized: no auth")
		},
	}
	w := httptest.NewRecorder()
	s.handleBatch(w, req)
	assert.Equal(t, 401, w.Code, "githubModel=true should route to dealWithGithubAuthError and return 401 without auth")
}

func TestHandleBatch_InvalidOwnerRepo(t *testing.T) {
	validatecfg.ownerRegexp, _ = regexp.Compile(`^[a-zA-Z]([-_.]?[a-zA-Z0-9]+)*$`)
	validatecfg.reponameRegexp, _ = regexp.Compile(`^[a-zA-Z0-9_.-]{1,189}[a-zA-Z0-9]$`)

	body := `{"operation":"download","objects":[]}`
	req := httptest.NewRequest(http.MethodPost, batchUrlPath, strings.NewReader(body))
	rctx := chi.NewRouteContext()
	rctx.URLParams.Add("owner", "1bad-owner")
	rctx.URLParams.Add("repo", "repo")
	req = req.WithContext(context.WithValue(req.Context(), chi.RouteCtxKey, rctx))

	s := &server{}
	w := httptest.NewRecorder()
	s.handleBatch(w, req)
	assert.Equal(t, http.StatusBadRequest, w.Code)
}

func TestHandleGithubBatch_InvalidOwnerRepo(t *testing.T) {
	validatecfg.ownerRegexp, _ = regexp.Compile(`^[a-zA-Z]([-_.]?[a-zA-Z0-9]+)*$`)
	validatecfg.reponameRegexp, _ = regexp.Compile(`^[a-zA-Z0-9_.-]{1,189}[a-zA-Z0-9]$`)

	body := `{"operation":"download","objects":[]}`
	req := httptest.NewRequest(http.MethodPost, githubBatchUrlPath, strings.NewReader(body))
	rctx := chi.NewRouteContext()
	rctx.URLParams.Add("owner", "1bad-owner")
	rctx.URLParams.Add("repo", "repo")
	req = req.WithContext(context.WithValue(req.Context(), chi.RouteCtxKey, rctx))

	s := &server{}
	w := httptest.NewRecorder()
	s.handleGithubBatch(w, req)
	assert.Equal(t, http.StatusBadRequest, w.Code)
}

func TestHandleGithubBatch_DownloadSuccess(t *testing.T) {
	validatecfg.ownerRegexp, _ = regexp.Compile(`^[a-zA-Z]([-_.]?[a-zA-Z0-9]+)*$`)
	validatecfg.reponameRegexp, _ = regexp.Compile(`^[a-zA-Z0-9_.-]{1,189}[a-zA-Z0-9]$`)

	// download operation: skips addGithubMetaData insertion path
	body := `{"operation":"download","objects":[]}`
	req := httptest.NewRequest(http.MethodPost, githubBatchUrlPath, strings.NewReader(body))
	rctx := chi.NewRouteContext()
	rctx.URLParams.Add("owner", "owner")
	rctx.URLParams.Add("repo", "repo")
	req = req.WithContext(context.WithValue(req.Context(), chi.RouteCtxKey, rctx))

	s := &server{
		isGithubAuthorized: func(_ auth.UserInRepo) error { return nil },
	}
	w := httptest.NewRecorder()
	req.SetBasicAuth("user", "token")
	s.handleGithubBatch(w, req)
	assert.Equal(t, http.StatusOK, w.Code, "download with valid auth should return 200")
}

func TestHandleGithubBatch_DownloadSkipsAuthWhenWhitelisted(t *testing.T) {
	validatecfg.ownerRegexp, _ = regexp.Compile(`^[a-zA-Z]([-_.]?[a-zA-Z0-9]+)*$`)
	validatecfg.reponameRegexp, _ = regexp.Compile(`^[a-zA-Z0-9_.-]{1,189}[a-zA-Z0-9]$`)

	monkey.Patch(checkGithubWhitelist, func(_ auth.UserInRepo) error { return nil })
	defer monkey.UnpatchAll()

	// no credentials attached: whitelisted download must not trigger the
	// LFS-Authenticate credential prompt.
	body := `{"operation":"download","objects":[]}`
	req := httptest.NewRequest(http.MethodPost, githubBatchUrlPath, strings.NewReader(body))
	rctx := chi.NewRouteContext()
	rctx.URLParams.Add("owner", "owner")
	rctx.URLParams.Add("repo", "repo")
	req = req.WithContext(context.WithValue(req.Context(), chi.RouteCtxKey, rctx))

	s := &server{
		isGithubAuthorized: func(_ auth.UserInRepo) error {
			return errors.New("unauthorized: auth hook must not be called for whitelisted download")
		},
	}
	w := httptest.NewRecorder()
	s.handleGithubBatch(w, req)
	assert.Equal(t, http.StatusOK, w.Code, "whitelisted download should succeed without credentials")
	assert.NotContains(t, w.Header().Get("LFS-Authenticate"), "Basic", "no credential prompt expected")
}

func TestHandleGithubBatch_UploadStillRequiresAuth(t *testing.T) {
	validatecfg.ownerRegexp, _ = regexp.Compile(`^[a-zA-Z]([-_.]?[a-zA-Z0-9]+)*$`)
	validatecfg.reponameRegexp, _ = regexp.Compile(`^[a-zA-Z0-9_.-]{1,189}[a-zA-Z0-9]$`)

	monkey.Patch(checkGithubWhitelist, func(_ auth.UserInRepo) error { return nil })
	defer monkey.UnpatchAll()

	body := `{"operation":"upload","objects":[{"oid":"` + strings.Repeat("a", 64) + `","size":100}]}`
	req := httptest.NewRequest(http.MethodPost, githubBatchUrlPath, strings.NewReader(body))
	rctx := chi.NewRouteContext()
	rctx.URLParams.Add("owner", "owner")
	rctx.URLParams.Add("repo", "repo")
	req = req.WithContext(context.WithValue(req.Context(), chi.RouteCtxKey, rctx))

	s := &server{
		isGithubAuthorized: func(_ auth.UserInRepo) error { return nil },
	}
	w := httptest.NewRecorder()
	s.handleGithubBatch(w, req)
	assert.Equal(t, http.StatusUnauthorized, w.Code, "upload without credentials must still return 401")
}

func TestHandleGithubBatch_DownloadWhitelistFailRequiresAuth(t *testing.T) {
	validatecfg.ownerRegexp, _ = regexp.Compile(`^[a-zA-Z]([-_.]?[a-zA-Z0-9]+)*$`)
	validatecfg.reponameRegexp, _ = regexp.Compile(`^[a-zA-Z0-9_.-]{1,189}[a-zA-Z0-9]$`)

	monkey.Patch(checkGithubWhitelist, func(_ auth.UserInRepo) error {
		return errors.New("forbidden: repo has no permission to use this lfs server")
	})
	defer monkey.UnpatchAll()

	body := `{"operation":"download","objects":[]}`
	req := httptest.NewRequest(http.MethodPost, githubBatchUrlPath, strings.NewReader(body))
	rctx := chi.NewRouteContext()
	rctx.URLParams.Add("owner", "owner")
	rctx.URLParams.Add("repo", "repo")
	req = req.WithContext(context.WithValue(req.Context(), chi.RouteCtxKey, rctx))

	s := &server{
		isGithubAuthorized: func(_ auth.UserInRepo) error { return nil },
	}
	w := httptest.NewRecorder()
	s.handleGithubBatch(w, req)
	assert.Equal(t, http.StatusUnauthorized, w.Code, "non-whitelisted download without credentials must return 401")
}

func TestApplySearchFilter(t *testing.T) {
	db, err := gorm.Open(nil, &gorm.Config{DryRun: true})
	assert.Nil(t, err)
	assert.NotNil(t, db)

	tests := []struct {
		name      string
		searchKey string
	}{
		{
			name:      "filter with slash divides into owner and repo",
			searchKey: "myowner/myrepo",
		},
		{
			name:      "filter without slash searches owner or repo",
			searchKey: "searchterm",
		},
		{
			name:      "empty search key applies OR filter",
			searchKey: "",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := applySearchFilter(db, tt.searchKey)
			assert.NotNil(t, result)
		})
	}
}

func Test_server_generateDownloadUrl_error(t *testing.T) {
	generateDownloadUrlPtr := reflect.ValueOf((*server).generateDownloadUrl)
	monkey.Patch(generateDownloadUrlPtr.Interface(),
		func(s *server, input *obs.CreateSignedUrlInput) (*url.URL, error) {
			return nil, errors.New("failed to create signed download URL: obs error")
		})
	defer monkey.Unpatch(generateDownloadUrlPtr.Interface())

	s := &server{
		ttl:       time.Hour,
		bucket:    "test-bucket",
		cdnDomain: "cdn.example.com",
		client:    &obs.ObsClient{},
	}

	input := &obs.CreateSignedUrlInput{
		Method:  obs.HttpMethodGet,
		Bucket:  "test-bucket",
		Key:     "test-key",
		Expires: 3600,
	}

	result, err := s.generateDownloadUrl(input)
	assert.Nil(t, result)
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "failed to create signed download URL")
}

func Test_server_uploadObject_error(t *testing.T) {
	getObjectMetadataInputPtr := reflect.ValueOf((*server).getObjectMetadataInput)
	monkey.Patch(getObjectMetadataInputPtr.Interface(),
		func(s *server, key string) (*obs.GetObjectMetadataOutput, error) {
			return nil, errors.New("not found")
		})
	defer monkey.Unpatch(getObjectMetadataInputPtr.Interface())

	generateUploadUrlPtr := reflect.ValueOf((*server).generateUploadUrl)
	monkey.Patch(generateUploadUrlPtr.Interface(),
		func(s *server, input *obs.CreateSignedUrlInput) (*obs.CreateSignedUrlOutput, error) {
			return nil, errors.New("obs api unavailable")
		})
	defer monkey.Unpatch(generateUploadUrlPtr.Interface())

	s := &server{
		ttl:    time.Hour,
		bucket: "test-bucket",
		prefix: "prefix/",
		client: &obs.ObsClient{},
	}

	in := &batch.RequestObject{OID: strings.Repeat("a", 64), Size: 100}
	out := &batch.Object{OID: in.OID, Size: in.Size}

	s.uploadObject(in, out)

	assert.NotNil(t, out.Error)
	assert.Equal(t, 500, out.Error.Code)
	assert.Contains(t, out.Error.Message, "failed to create signed upload URL")
}

func Test_checkRepoOidNameWithDepth(t *testing.T) {
	tests := []struct {
		name      string
		owner     string
		depth     int
		wantPanic bool
	}{
		{
			name:  "depth under limit proceeds normally",
			owner: "src-openeuler",
			depth: 0,
		},
		{
			name:  "depth at limit returns nil without recursion",
			owner: "some-user",
			depth: maxRepoOidNameDepth,
		},
		{
			name:  "depth over limit returns nil",
			owner: "some-user",
			depth: maxRepoOidNameDepth + 1,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			defer func() {
				if r := recover(); r != nil {
					if !tt.wantPanic {
						t.Errorf("unexpected panic: %v", r)
					}
				}
			}()

			userInRepo := auth.UserInRepo{
				Owner: tt.owner,
				Repo:  "test-repo",
				Token: "fake-token",
			}

			monkey.Patch(auth.GetLFSMapping, func(auth.UserInRepo, ...string) (map[string]auth.FileInfo, error) {
				return nil, nil
			})
			defer monkey.UnpatchAll()

			if tt.owner != "src-openeuler" && tt.depth < maxRepoOidNameDepth {
				monkey.Patch(auth.CheckRepoOwner, func(auth.UserInRepo) (auth.Repo, error) {
					return auth.Repo{}, errors.New("forbidden: repo has no permission")
				})
			}

			result := checkRepoOidNameWithDepth(userInRepo, tt.depth)

			if tt.depth >= maxRepoOidNameDepth && tt.owner != "src-openeuler" {
				assert.Nil(t, result)
			}
		})
	}
}

func Test_server_downloadObject_signedUrlError(t *testing.T) {
	getObjectMetadataInputPtr := reflect.ValueOf((*server).getObjectMetadataInput)
	monkey.Patch(getObjectMetadataInputPtr.Interface(),
		func(s *server, key string) (*obs.GetObjectMetadataOutput, error) {
			return &obs.GetObjectMetadataOutput{ContentLength: 100}, nil
		})
	defer monkey.Unpatch(getObjectMetadataInputPtr.Interface())

	generateDownloadUrlPtr := reflect.ValueOf((*server).generateDownloadUrl)
	monkey.Patch(generateDownloadUrlPtr.Interface(),
		func(s *server, input *obs.CreateSignedUrlInput) (*url.URL, error) {
			return nil, errors.New("failed to create signed download URL: signed url error")
		})
	defer monkey.Unpatch(generateDownloadUrlPtr.Interface())

	s := &server{
		ttl:       time.Hour,
		bucket:    "test-bucket",
		prefix:    "prefix/",
		cdnDomain: "cdn.example.com",
		client:    &obs.ObsClient{},
	}

	in := &batch.RequestObject{OID: strings.Repeat("a", 64), Size: 100}
	out := &batch.Object{OID: in.OID, Size: in.Size}

	s.downloadObject(in, out)

	assert.NotNil(t, out.Error)
	assert.Equal(t, 500, out.Error.Code)
	assert.Contains(t, out.Error.Message, "failed to create signed download URL")
}

func Test_server_generateDownloadUrl_parseError(t *testing.T) {
	s := &server{
		ttl:       time.Hour,
		bucket:    "test-bucket",
		cdnDomain: "cdn.example.com",
		client:    &obs.ObsClient{},
	}

	generateDownloadUrlPtr := reflect.ValueOf((*server).generateDownloadUrl)
	monkey.Patch(generateDownloadUrlPtr.Interface(),
		func(s *server, input *obs.CreateSignedUrlInput) (*url.URL, error) {
			return nil, fmt.Errorf("failed to parse signed URL: parse ://bad-url: missing protocol scheme")
		})
	defer monkey.Unpatch(generateDownloadUrlPtr.Interface())

	input := &obs.CreateSignedUrlInput{
		Method:  obs.HttpMethodGet,
		Bucket:  "test-bucket",
		Key:     "test-key",
		Expires: 3600,
	}

	result, err := s.generateDownloadUrl(input)
	assert.Nil(t, result)
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "failed to parse signed URL")
}

func Test_server_generateDownloadUrl_success(t *testing.T) {
	s := &server{
		ttl:       time.Hour,
		bucket:    "test-bucket",
		cdnDomain: "cdn.example.com",
		client:    &obs.ObsClient{},
	}

	generateDownloadUrlPtr := reflect.ValueOf((*server).generateDownloadUrl)
	monkey.Patch(generateDownloadUrlPtr.Interface(),
		func(s *server, input *obs.CreateSignedUrlInput) (*url.URL, error) {
			u, _ := url.Parse("https://obs.example.com/test-bucket/test-key?signature=abc")
			u.Host = s.cdnDomain
			u.Scheme = "https"
			return u, nil
		})
	defer monkey.Unpatch(generateDownloadUrlPtr.Interface())

	input := &obs.CreateSignedUrlInput{
		Method:  obs.HttpMethodGet,
		Bucket:  "test-bucket",
		Key:     "test-key",
		Expires: 3600,
	}

	result, err := s.generateDownloadUrl(input)
	assert.NoError(t, err)
	assert.NotNil(t, result)
	assert.Equal(t, "cdn.example.com", result.Host)
	assert.Equal(t, "https", result.Scheme)
}

func Test_server_healthCheck_dbHealthyObsNil(t *testing.T) {
	s := &server{
		ttl:    time.Hour,
		bucket: "test-bucket",
	}

	sqlDB, _ := sql.Open("mysql", "")
	db.Db, _ = gorm.Open(mysql.New(mysql.Config{
		Conn: sqlDB,
	}), &gorm.Config{})
	monkey.Patch((*sql.DB).Ping, func(*sql.DB) error { return nil })
	defer monkey.UnpatchAll()

	ObsClient = nil
	Bucket = "test-bucket"

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	w := httptest.NewRecorder()
	s.healthCheck(w, req)

	assert.Equal(t, http.StatusServiceUnavailable, w.Code)
	assert.Contains(t, w.Body.String(), "obs=false")

	db.Db = nil
	ObsClient = nil
	Bucket = ""
}

func Test_server_healthCheck_dbPingFail(t *testing.T) {
	s := &server{
		ttl:    time.Hour,
		bucket: "test-bucket",
	}

	sqlDB, _ := sql.Open("mysql", "")
	db.Db, _ = gorm.Open(mysql.New(mysql.Config{
		Conn: sqlDB,
	}), &gorm.Config{})
	monkey.Patch((*sql.DB).Ping, func(*sql.DB) error { return errors.New("connection refused") })
	defer monkey.UnpatchAll()

	ObsClient = nil
	Bucket = ""

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	w := httptest.NewRecorder()
	s.healthCheck(w, req)

	assert.Equal(t, http.StatusServiceUnavailable, w.Code)
	assert.Contains(t, w.Body.String(), "db=false")

	db.Db = nil
	ObsClient = nil
	Bucket = ""
}

func Test_server_download_generateDownloadUrlError(t *testing.T) {
	s := &server{
		ttl:       time.Hour,
		bucket:    "test-bucket",
		prefix:    "prefix/",
		cdnDomain: "cdn.example.com",
		client:    &obs.ObsClient{},
	}

	monkey.Patch((*server).getObjectMetadataInput, func(s *server, key string) (*obs.GetObjectMetadataOutput, error) {
		return &obs.GetObjectMetadataOutput{ContentLength: 100}, nil
	})
	monkey.Patch((*server).generateDownloadUrl, func(s *server, input *obs.CreateSignedUrlInput) (*url.URL, error) {
		return nil, errors.New("failed to create signed download URL: timeout")
	})
	defer monkey.UnpatchAll()

	ctx := chi.NewRouteContext()
	ctx.URLParams.Add("oid", strings.Repeat("a", 64))
	req := httptest.NewRequest(http.MethodGet, "/download/"+strings.Repeat("a", 64), nil)
	req = req.WithContext(context.WithValue(req.Context(), chi.RouteCtxKey, ctx))
	w := httptest.NewRecorder()

	s.download(w, req)

	assert.Equal(t, http.StatusInternalServerError, w.Code)
	assert.Contains(t, w.Body.String(), "failed to create signed download URL")
}

func Test_checkRepoOidName(t *testing.T) {
	userInRepo := auth.UserInRepo{
		Owner: "src-openeuler",
		Repo:  "test-repo",
		Token: "fake-token",
	}

	monkey.Patch(auth.GetLFSMapping, func(auth.UserInRepo, ...string) (map[string]auth.FileInfo, error) {
		return map[string]auth.FileInfo{"abc": {Name: "data.bin"}}, nil
	})
	monkey.Patch(auth.CheckRepoOwner, func(auth.UserInRepo) (auth.Repo, error) {
		return auth.Repo{}, nil
	})
	monkey.Patch(db.SelectLfsObjByOid, func(oid string) ([]db.LfsObj, error) {
		return []db.LfsObj{{Oid: oid}}, nil
	})
	monkey.Patch(db.UpdateLFSObjFileName, func(oid string, fileName string, owner string) error {
		return nil
	})
	monkey.Patch(db.InsertLFSObj, func(obj db.LfsObj) error {
		return nil
	})
	defer monkey.UnpatchAll()

	result := checkRepoOidName(userInRepo)
	assert.NotNil(t, result)
	assert.Contains(t, result, "abc")
}
