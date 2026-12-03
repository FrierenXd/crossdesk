package main

import (
	"context"
	"errors"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/FrierenXd/crossdesk/apps/account-server/internal/api"
	"github.com/FrierenXd/crossdesk/apps/account-server/internal/config"
	"github.com/FrierenXd/crossdesk/apps/account-server/internal/crypto"
	"github.com/FrierenXd/crossdesk/apps/account-server/internal/store"
)

func main() {
	cfg, err := config.Load()
	if err != nil {
		log.Fatalf("load config: %v", err)
	}

	st, err := store.Open(cfg.DBPath)
	if err != nil {
		log.Fatalf("open database: %v", err)
	}
	defer func() { _ = st.Close() }()

	if err := bootstrapAdmin(context.Background(), cfg, st); err != nil {
		log.Fatalf("bootstrap admin: %v", err)
	}

	cm := crypto.NewManager(cfg.AppSecretKey)
	srv := api.NewServer(cfg, st, cm)

	httpServer := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	go func() {
		log.Printf("crossdesk-account-server %s listening on %s (db=%s)", api.ServerVersion, cfg.ListenAddr, cfg.DBPath)
		if err := httpServer.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Fatalf("listen: %v", err)
		}
	}()

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGINT, syscall.SIGTERM)
	<-stop

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	srv.Close()
	_ = httpServer.Shutdown(ctx)
}

func bootstrapAdmin(ctx context.Context, cfg *config.Config, st *store.Store) error {
	count, err := st.CountUsers(ctx)
	if err != nil {
		return err
	}
	if count > 0 {
		return nil
	}
	password := cfg.BootstrapPassword
	generated := false
	if password == "" {
		randHex, err := crypto.RandomHex(8)
		if err != nil {
			return err
		}
		password = randHex
		generated = true
	}
	hash, err := crypto.HashPassword(password)
	if err != nil {
		return err
	}
	admin, err := st.CreateUser(ctx, cfg.BootstrapAdmin, "Administrator", hash, "admin")
	if err != nil {
		return err
	}
	if generated {
		log.Printf("============================================================")
		log.Printf("Initialized default admin account: username=%s password=%s", admin.Username, password)
		log.Printf("Please change this password after first login!")
		log.Printf("============================================================")
	} else {
		log.Printf("Initialized default admin account: username=%s (password from ADMIN_PASSWORD)", admin.Username)
	}
	return nil
}
