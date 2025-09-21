package main

import (
	"jwt-auth/controllers"
	"jwt-auth/initializers"
	"jwt-auth/middleware"

	// "jwt-auth/middleware"

	"github.com/gin-gonic/gin"
)

// import "fmt"

func init() {
	initializers.LoadEnvVariables()
	initializers.ConnectToDb()
	initializers.SyncDatabase()
}

func main() {
	// fmt.Println("Hello2")
	r := gin.Default()

	r.GET("/ping", func(c *gin.Context) {
		c.JSON(200, gin.H{
			"message": "pong",
		})
	})

	r.POST("/signup", controllers.Signup)
	r.POST("/login", controllers.Login)
	r.GET("/validate", middleware.RequireAuth, controllers.Validate)
	// r.GET("/validate", controllers.Validate)

	r.Run()
}
