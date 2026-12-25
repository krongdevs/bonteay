package com.angkorvault.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.PrePersist;
import jakarta.persistence.Table;

import java.time.Instant;
import java.util.UUID;

@Entity
@Table(name = "shared_folder_members")
public class SharedFolderMember {

    @Id
    @Column(name = "id", length = 36, nullable = false, updatable = false)
    private String id;

    @Column(name = "folder_id", length = 36, nullable = false, updatable = false)
    private String folderId;

    @Column(name = "member_email", length = 320, nullable = false)
    private String memberEmail;

    @Column(name = "permission", length = 16, nullable = false)
    private String permission = "READ";

    @Column(name = "created_at", nullable = false, updatable = false)
    private Instant createdAt;

    protected SharedFolderMember() {
    }

    public SharedFolderMember(String folderId, String memberEmail, String permission) {
        this.id = UUID.randomUUID().toString();
        this.folderId = folderId;
        this.memberEmail = memberEmail;
        this.permission = permission;
    }

    @PrePersist
    void onCreate() {
        if (this.id == null) {
            this.id = UUID.randomUUID().toString();
        }
        this.createdAt = Instant.now();
    }

    public String getId() {
        return id;
    }

    public String getFolderId() {
        return folderId;
    }

    public String getMemberEmail() {
        return memberEmail;
    }

    public String getPermission() {
        return permission;
    }

    public void setPermission(String permission) {
        this.permission = permission;
    }

    public Instant getCreatedAt() {
        return createdAt;
    }
}
