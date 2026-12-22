module example.com/fixture

go 1.21

require (
	golang.org/x/text v0.3.6
	github.com/gin-gonic/gin v1.6.0 // indirect
	example.com/localpkg v0.0.0
)

require github.com/stretchr/testify v1.4.0

replace (
	example.com/localpkg => ../localpkg
	github.com/old/mod => github.com/new/mod v1.0.0
)

exclude github.com/bad/mod v0.1.0
