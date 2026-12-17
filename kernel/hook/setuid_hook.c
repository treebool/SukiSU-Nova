#ifdef CONFIG_KSU_SUSFS
extern struct work_struct susfs_extra_works;

static inline void ksu_handle_extra_susfs_work(void)
{
	if (work_pending(&susfs_extra_works))
		return;

	schedule_work(&susfs_extra_works);
}
#endif

static __always_inline void ksu_handle_setresuid_cred(struct cred *new, const struct cred *old)
{
	if (!new || !old)
		return;

	uid_t new_uid = ksu_get_uid_t(new->uid);
	uid_t old_uid = ksu_get_uid_t(old->uid);

	// old process is not root, ignore it.
	if (unlikely(!!old_uid))
		return;

#ifdef CONFIG_KSU_SUSFS
	/*
	 * MoonWake carries the SuSFS 2.3.x patch, which uses the LSM
	 * task_fix_setuid hook rather than a kernel/sys.c inline call.
	 * Only zygote-spawned processes are relevant to SuSFS state tracking.
	 */
	if (!susfs_is_sid_equal(old, susfs_zygote_sid))
		return;
#endif

	if (IS_ENABLED(CONFIG_KSU_DEBUG))
		pr_info("handle_setresuid from %d to %d\n", old_uid, new_uid);

	// we dont have those new fancy things upstream has
	// lets just do the original thing where we disable seccomp
	if (unlikely(is_uid_manager(new_uid)))
		goto install_ksu_fd;

	if (ksu_is_allow_uid_for_current(new_uid))
		goto kill_seccomp;

#ifdef CONFIG_KSU_SUSFS
	/*
	 * Mark processes whose module mounts are being hidden and run the
	 * deferred SuSFS work (sus_path loop refresh). SuSFS 2.3.x exposes
	 * susfs_set_current_proc_umounted() from <linux/susfs_def.h>.
	 */
	if ((is_appuid(new_uid) && ksu_uid_should_umount(new_uid)) ||
	    is_isolated_process(new_uid)) {
		ksu_handle_umount(new, old);
		ksu_handle_extra_susfs_work();
		susfs_set_current_proc_umounted();
		return;
	}
#endif

	// Handle kernel umount
	ksu_handle_umount(new, old);
	return;

install_ksu_fd:
	pr_info("install fd for manager: %d\n", new_uid);
	ksu_install_fd();

kill_seccomp:
	disable_seccomp();
	set_thread_flag(TIF_KSU_MANAGED); // sucompat fast-path
	return;
}
