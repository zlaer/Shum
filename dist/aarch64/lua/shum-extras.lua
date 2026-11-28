-- shum-extras.lua: Custom zapret2 Lua helpers for zapret-discord-youtube parity

-- Replicates zapret v1: --dpi-desync=hostfakesplit --dpi-desync-hostfakesplit-mod=host=X,altorder=1
-- Transmission sequence (v1 desync.c:2092-2238, ordering == 1):
--   1. before_host (orig)
--   2. fake host..endhost-1 (fake1, unless nofake1)
--   3. after_host (orig; supports optional disorder_after)
--   4. real host..endhost-1 (orig; supports optional midhost)
-- Note: fake2 is omitted in altorder=1 (unless explicit arg fake2 is set).
function hostfakesplit_altorder(ctx, desync)
	if not desync.dis.tcp then
		if not desync.dis.icmp then instance_cutoff_shim(ctx, desync) end
		return
	end
	direction_cutoff_opposite(ctx, desync)
	if desync.arg.optional and desync.arg.blob and not blob_exist(desync, desync.arg.blob) then
		DLOG("hostfakesplit_altorder: blob '"..desync.arg.blob.."' not found. skipped")
		return
	end
	local data = blob_or_def(desync, desync.arg.blob) or desync.reasm_data or desync.dis.payload
	if #data > 0 and direction_check(desync) and payload_check(desync) then
		if replay_first(desync) then
			local pos = resolve_range(data, desync.l7payload, "host,endhost-1", true)
			if pos then
				if b_debug then DLOG("hostfakesplit_altorder: resolved host range: "..table.concat(zero_based_pos(pos)," ")) end

				local part, fakehost
				local opts_orig = {rawsend = rawsend_opts_base(desync), reconstruct = {}, ipfrag = {}, ipid = desync.arg, fooling = {tcp_ts_up = desync.arg.tcp_ts_up}}
				local opts_fake = {rawsend = rawsend_opts(desync), reconstruct = reconstruct_opts(desync), ipfrag = {}, ipid = desync.arg, fooling = desync.arg}

				if pos[1] > 1 then
					part = string.sub(data, 1, pos[1] - 1)
					if b_debug then DLOG("hostfakesplit_altorder: sending before_host part 0-"..(pos[1]-2).." len="..#part.." : "..hexdump_dlog(part)) end
					if not rawsend_payload_segmented(desync, part, 0, opts_orig) then return VERDICT_PASS end
				end

				fakehost = genhost(pos[2] - pos[1] + 1, desync.arg.host)

				if not desync.arg.nofake1 then
					if b_debug then DLOG("hostfakesplit_altorder: sending fake host part (1) "..(pos[1]-1).."-"..(pos[2]-1).." len="..#fakehost.." : "..hexdump_dlog(fakehost)) end
					if not rawsend_payload_segmented(desync, fakehost, pos[1] - 1, opts_fake) then return VERDICT_PASS end
				end

				local disorder_after_pos
				if desync.arg.disorder_after then
					disorder_after_pos = resolve_pos(data, desync.l7payload, desync.arg.disorder_after == "" and "-1" or desync.arg.disorder_after)
					if disorder_after_pos then
						if disorder_after_pos <= (pos[2] + 1) then
							DLOG("hostfakesplit_altorder: disorder_after marker '"..(disorder_after_pos-1).."' resolved to pos not after after_host pos "..pos[2])
							disorder_after_pos = nil
						end
					else
						DLOG("hostfakesplit_altorder: could not resolve disorder_after marker '"..desync.arg.disorder_after.."'")
					end
				end
				if pos[2] < #data then
					if disorder_after_pos then
						part = string.sub(data, disorder_after_pos)
						if b_debug then DLOG("hostfakesplit_altorder: sending after_host part (2) "..(disorder_after_pos-1).."-"..(#data-1).." len="..#part.." : "..hexdump_dlog(part)) end
						if not rawsend_payload_segmented(desync, part, disorder_after_pos - 1, opts_orig) then return VERDICT_PASS end

						part = string.sub(data, pos[2] + 1, disorder_after_pos - 1)
						if b_debug then DLOG("hostfakesplit_altorder: sending after_host part (1) "..pos[2].."-"..(disorder_after_pos-2).." len="..#part.." : "..hexdump_dlog(part)) end
					else
						part = string.sub(data, pos[2] + 1)
						if b_debug then DLOG("hostfakesplit_altorder: sending after_host part "..pos[2].."-"..(#data-1).." len="..#part.." : "..hexdump_dlog(part)) end
					end
					if not rawsend_payload_segmented(desync, part, pos[2], opts_orig) then return VERDICT_PASS end
				end

				local midhost
				if desync.arg.midhost then
					midhost = resolve_pos(data, desync.l7payload, desync.arg.midhost)
					if midhost then
						if midhost <= pos[1] or midhost > pos[2] then
							DLOG("hostfakesplit_altorder: midhost is not inside the host range")
							midhost = nil
						end
					else
						DLOG("hostfakesplit_altorder: cannot resolve midhost marker '"..desync.arg.midhost.."'")
					end
				end
				if midhost then
					part = string.sub(data, pos[1], midhost - 1)
					if b_debug then DLOG("hostfakesplit_altorder: sending real host part 1 "..(pos[1]-1).."-"..(midhost-2).." len="..#part.." : "..hexdump_dlog(part)) end
					if not rawsend_payload_segmented(desync, part, pos[1] - 1, opts_orig) then return VERDICT_PASS end

					part = string.sub(data, midhost, pos[2])
					if b_debug then DLOG("hostfakesplit_altorder: sending real host part 2 "..(midhost-1).."-"..(pos[2]-1).." len="..#part.." : "..hexdump_dlog(part)) end
					if not rawsend_payload_segmented(desync, part, midhost - 1, opts_orig) then return VERDICT_PASS end
				else
					part = string.sub(data, pos[1], pos[2])
					if b_debug then DLOG("hostfakesplit_altorder: sending real host part "..(pos[1]-1).."-"..(pos[2]-1).." len="..#part.." : "..hexdump_dlog(part)) end
					if not rawsend_payload_segmented(desync, part, pos[1] - 1, opts_orig) then return VERDICT_PASS end
				end

				if desync.arg.fake2 then
					if b_debug then DLOG("hostfakesplit_altorder: sending fake host part (2) "..(pos[1]-1).."-"..(pos[2]-1).." len="..#fakehost.." : "..hexdump_dlog(fakehost)) end
					if not rawsend_payload_segmented(desync, fakehost, pos[1] - 1, opts_fake) then return VERDICT_PASS end
				end

				replay_drop_set(desync)
				return desync.arg.nodrop and VERDICT_PASS or VERDICT_DROP
			else
				DLOG("hostfakesplit_altorder: host range cannot be resolved")
			end
		else
			DLOG("hostfakesplit_altorder: not acting on further replay pieces")
		end
		if replay_drop(desync) then
			return desync.arg.nodrop and VERDICT_PASS or VERDICT_DROP
		end
	end
end
