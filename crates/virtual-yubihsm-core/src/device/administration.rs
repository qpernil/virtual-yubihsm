use super::*;

impl Device {
    pub(super) fn get_device_info(&self, data: &[u8]) -> Result<Vec<u8>> {
        match decode_request::<GetDeviceInfoRequest>(data)?.selector {
            None => {
                let algorithms = self.enabled_algorithms();
                let mut output = Vec::with_capacity(9 + algorithms.len());
                output.extend_from_slice(&self.config.version);
                output.extend_from_slice(&self.config.serial.to_be_bytes());
                output.push(self.config.log_capacity);
                output.push(self.audit.entries.len().try_into().unwrap_or(u8::MAX));
                output.extend_from_slice(&algorithms);
                Ok(output)
            }
            Some(1) => Ok(self.config.part_number.to_vec()),
            Some(_) => Err(DeviceError::InvalidData),
        }
    }

    pub(super) fn get_log_entries(&self, data: &[u8]) -> Result<Vec<u8>> {
        decode_request::<GetLogEntriesRequest>(data)?;
        let mut output = Vec::with_capacity(5 + self.audit.entries.len() * 32);
        output.extend_from_slice(&self.audit.unlogged_boot.to_be_bytes());
        output.extend_from_slice(&self.audit.unlogged_authentication.to_be_bytes());
        output.push(self.audit.entries.len().try_into().unwrap_or(u8::MAX));
        for entry in &self.audit.entries {
            entry.encode(&mut output);
        }
        Ok(output)
    }

    pub(super) fn set_log_index(&mut self, data: &[u8]) -> Result<Vec<u8>> {
        let index = decode_request::<SetLogIndexRequest>(data)?.index;
        // Entry numbers wrap at 65535. Only the stored order tells us
        // which entries precede an acknowledgement. Ignore stale indices.
        if let Some(position) = self
            .audit
            .entries
            .iter()
            .position(|entry| entry.number == index)
        {
            self.audit.entries.drain(..=position);
        }
        Ok(Vec::new())
    }

    pub(super) fn get_option(&self, data: &[u8]) -> Result<Vec<u8>> {
        let option = decode_request::<GetOptionRequest>(data)?.option;
        match option {
            OPTION_FORCE_AUDIT => Ok(vec![self.options.force_audit]),
            OPTION_COMMAND_AUDIT => {
                let mut output = Vec::new();
                for command in 0..=u8::MAX {
                    if CommandCode::from_byte(command)
                        .is_some_and(CommandCode::supported_by_firmware)
                    {
                        output.extend_from_slice(&[
                            command,
                            self.options
                                .command_audit
                                .get(&command)
                                .copied()
                                .unwrap_or(OPTION_OFF),
                        ]);
                    }
                }
                Ok(output)
            }
            OPTION_ALGORITHM_TOGGLE => {
                let mut output = Vec::with_capacity(self.config.algorithms.len() * 2);
                for algorithm in self.config.algorithms.iter().filter(|algorithm| {
                    Algorithm::from_byte(**algorithm).is_some_and(Algorithm::supported_by_firmware)
                }) {
                    output.extend_from_slice(&[
                        *algorithm,
                        self.options
                            .algorithm_toggle
                            .get(algorithm)
                            .copied()
                            .unwrap_or(OPTION_ON),
                    ]);
                }
                Ok(output)
            }
            OPTION_FIPS_MODE => Ok(vec![self.options.fips_mode]),
            _ => Err(DeviceError::InvalidData),
        }
    }

    pub(super) fn set_option(&mut self, data: &[u8]) -> Result<Vec<u8>> {
        let request = decode_request::<SetOptionRequest>(data)?;
        let option = request.option;
        let values = request.values;
        match option {
            OPTION_FORCE_AUDIT => {
                let &[value] = values else {
                    return Err(DeviceError::WrongLength);
                };
                set_option_value(&mut self.options.force_audit, value)?;
            }
            OPTION_COMMAND_AUDIT => {
                if values.is_empty() || !values.len().is_multiple_of(2) {
                    return Err(DeviceError::WrongLength);
                }
                let mut updated = self.options.command_audit.clone();
                for pair in values.as_chunks::<2>().0 {
                    let Some(command) = CommandCode::from_byte(pair[0])
                        .filter(|command| command.supported_by_firmware())
                    else {
                        return Err(DeviceError::InvalidData);
                    };
                    if !valid_option_value(pair[1]) {
                        return Err(DeviceError::InvalidData);
                    }
                    if command == CommandCode::SessionMessage && pair[1] != OPTION_OFF {
                        return Err(DeviceError::InvalidData);
                    }
                    if updated.get(&pair[0]) == Some(&OPTION_FIX) && pair[1] != OPTION_FIX {
                        return Err(DeviceError::InsufficientPermissions);
                    }
                    updated.insert(pair[0], pair[1]);
                }
                self.options.command_audit = updated;
            }
            OPTION_ALGORITHM_TOGGLE => {
                self.require_fresh_device_for_algorithm_options()?;
                if values.is_empty() || !values.len().is_multiple_of(2) {
                    return Err(DeviceError::WrongLength);
                }
                let mut updated = self.options.algorithm_toggle.clone();
                for pair in values.as_chunks::<2>().0 {
                    if !self.config.algorithms.contains(&pair[0])
                        || !Algorithm::from_byte(pair[0])
                            .is_some_and(Algorithm::supported_by_firmware)
                        || !valid_option_value(pair[1])
                    {
                        return Err(DeviceError::InvalidData);
                    }
                    if updated.get(&pair[0]) == Some(&OPTION_FIX) && pair[1] != OPTION_FIX {
                        return Err(DeviceError::InsufficientPermissions);
                    }
                    updated.insert(pair[0], pair[1]);
                }
                self.options.algorithm_toggle = updated;
            }
            OPTION_FIPS_MODE => {
                self.require_fresh_device_for_algorithm_options()?;
                let &[value] = values else {
                    return Err(DeviceError::WrongLength);
                };
                set_option_value(&mut self.options.fips_mode, value)?;
            }
            _ => return Err(DeviceError::InvalidData),
        }
        Ok(Vec::new())
    }

    fn require_fresh_device_for_algorithm_options(&self) -> Result<()> {
        let factory_key = ObjectKey {
            object_type: ObjectType::AuthenticationKey,
            id: 1,
        };
        if self.objects.len() == 1 && self.objects.contains_key(&factory_key) {
            Ok(())
        } else {
            Err(DeviceError::InsufficientPermissions)
        }
    }

    fn enabled_algorithms(&self) -> Vec<u8> {
        self.config
            .algorithms
            .iter()
            .copied()
            .filter(|algorithm| self.algorithm_enabled(*algorithm))
            .collect()
    }

    fn algorithm_enabled(&self, algorithm: u8) -> bool {
        Algorithm::from_byte(algorithm).is_some_and(Algorithm::supported_by_firmware)
            && self.config.algorithms.contains(&algorithm)
            && self
                .options
                .algorithm_toggle
                .get(&algorithm)
                .copied()
                .unwrap_or(OPTION_ON)
                != OPTION_OFF
            && !(self.options.fips_mode != OPTION_OFF && fips_disallowed_algorithm(algorithm))
    }

    pub(super) fn require_algorithm_enabled(&self, algorithm: u8) -> Result<()> {
        if self.algorithm_enabled(algorithm) {
            Ok(())
        } else {
            Err(DeviceError::InvalidData)
        }
    }

    pub(super) fn should_audit(&self, command: CommandCode) -> bool {
        command_can_be_audited(command)
            && self
                .options
                .command_audit
                .get(&(command as u8))
                .copied()
                .unwrap_or(OPTION_OFF)
                != OPTION_OFF
    }

    pub(super) fn append_audit_entry(
        &mut self,
        authorization: SessionAuthorization,
        command: CommandCode,
        request: &Frame,
        result: u8,
    ) {
        if self.audit.entries.len() >= usize::from(self.config.log_capacity) {
            return;
        }
        let (target_key, second_key) = if command == CommandCode::AuthenticateSession {
            (authorization.authentication_key_id, 0)
        } else {
            audit_key_ids(command, &request.data)
        };
        let mut entry = AuditEntry {
            number: self.audit.next_number,
            command: command as u8,
            length: request.data.len().try_into().unwrap_or(u16::MAX),
            session_key: authorization.authentication_key_id,
            target_key,
            second_key,
            result,
            systick: self.audit.systick,
            digest: [0; 16],
        };
        let mut encoded = Vec::with_capacity(32);
        entry.encode(&mut encoded);
        let mut digest_input = Vec::with_capacity(32);
        digest_input.extend_from_slice(&encoded[..16]);
        digest_input.extend_from_slice(&self.audit.previous_digest);
        entry.digest.copy_from_slice(
            &software_key_core::digest::HashAlgorithm::Sha256.digest(&digest_input)[..16],
        );
        self.audit.previous_digest = entry.digest;
        self.audit.next_number = self.audit.next_number.wrapping_add(1).max(1);
        self.audit.systick = self.audit.systick.wrapping_add(1);
        self.audit.entries.push(entry);
        self.persistent_change = true;
    }

    pub(super) fn record_unlogged_authentication_if_full(&mut self) {
        if self.options.force_audit != OPTION_OFF
            && self.audit.entries.len() >= usize::from(self.config.log_capacity)
        {
            self.audit.unlogged_authentication =
                self.audit.unlogged_authentication.saturating_add(1);
            self.persistent_change = true;
        }
    }
}
